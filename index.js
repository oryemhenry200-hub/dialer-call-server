// Call server: checks who is calling, creates a private call room, and rings the other phone.
// Also tells the app which of a person's contacts use the app.
// Secrets come from environment variables set on Render, never written in this file:
//   LIVEKIT_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET, FIREBASE_SERVICE_ACCOUNT
import express from 'express';
import admin from 'firebase-admin';
import { AccessToken } from 'livekit-server-sdk';
import crypto from 'crypto';
import { hit } from './limiter.js';

const { LIVEKIT_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET, FIREBASE_SERVICE_ACCOUNT } = process.env;
for (const [k, v] of Object.entries({ LIVEKIT_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET, FIREBASE_SERVICE_ACCOUNT })) {
  if (!v) { console.error(`Missing environment variable: ${k}`); process.exit(1); }
}

admin.initializeApp({ credential: admin.credential.cert(JSON.parse(FIREBASE_SERVICE_ACCOUNT)) });
const db = admin.firestore();

const PHONE_RE = /^\+\d{8,15}$/;
const MINUTE = 60 * 1000;
const HOUR = 60 * MINUTE;

async function makeToken(identity, room) {
  const at = new AccessToken(LIVEKIT_API_KEY, LIVEKIT_API_SECRET, { identity, ttl: '15m' });
  at.addGrant({
    roomJoin: true,
    room,
    canPublish: true,
    canSubscribe: true,
    canPublishData: false, // calls only need audio
  });
  return at.toJwt();
}

/** Returns the verified sign-in details of the caller, or null if they are not signed in. */
async function verify(req) {
  try {
    const idToken = (req.headers.authorization || '').replace(/^Bearer /, '');
    return await admin.auth().verifyIdToken(idToken);
  } catch (e) {
    return null;
  }
}

/** Returns the caller's verified phone number, or null if they are not signed in. */
async function authenticate(req) {
  const decoded = await verify(req);
  return (decoded && decoded.phone_number) || null;
}

const app = express();
app.set('trust proxy', 1); // Render sits in front of the server, so use the real client address
app.use(express.json({ limit: '100kb' }));

// Used to check the server is awake
app.get('/', (_req, res) => res.send('ok'));

// Stops any single address from hammering the server
app.use((req, res, next) => {
  if (!hit(`ip:${req.ip}`, 60, MINUTE)) {
    return res.status(429).json({ error: 'too_many_requests' });
  }
  next();
});

app.post('/call', async (req, res) => {
  // 1. Who is calling? Only signed-in app users are allowed.
  const from = await authenticate(req);
  if (!from) return res.status(401).json({ error: 'not_signed_in' });

  // 2. Who are they calling?
  const to = req.body && req.body.to;
  if (typeof to !== 'string' || !PHONE_RE.test(to)) {
    return res.status(400).json({ error: 'bad_number' });
  }
  if (to === from) return res.status(400).json({ error: 'cannot_call_yourself' });

  // 3. Limits: a person can't start calls in a loop or keep ringing the same phone
  if (
    !hit(`call:${from}:min`, 6, MINUTE) ||
    !hit(`call:${from}:hour`, 60, HOUR) ||
    !hit(`pair:${from}>${to}`, 3, MINUTE) ||
    !hit(`ringing:${to}`, 10, MINUTE)
  ) {
    return res.status(429).json({ error: 'too_many_requests' });
  }

  try {
    const snap = await db.collection('tokens').doc(to).get();
    const fcmToken = snap.exists ? snap.data().fcmToken : null;
    if (!fcmToken) return res.status(404).json({ error: 'not_available' });

    // 4. Make a private room and one pass for each person
    const room = 'call_' + crypto.randomUUID();
    const [callerToken, calleeToken] = await Promise.all([
      makeToken(from, room),
      makeToken(to, room),
    ]);

    // 5. Ring the other phone
    try {
      await admin.messaging().send({
        token: fcmToken,
        data: { type: 'incoming_call', from, room, url: LIVEKIT_URL, token: calleeToken },
        android: { priority: 'high', ttl: 45000 },
      });
    } catch (e) {
      if (e.code === 'messaging/registration-token-not-registered') {
        // That phone no longer exists: forget its address
        await db.collection('tokens').doc(to).delete().catch(() => {});
        return res.status(404).json({ error: 'not_available' });
      }
      throw e;
    }

    res.json({ url: LIVEKIT_URL, token: callerToken, room });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'server_error' });
  }
});

// Which of these numbers belong to people who use the app?
app.post('/match', async (req, res) => {
  const me = await authenticate(req);
  if (!me) return res.status(401).json({ error: 'not_signed_in' });
  if (!hit(`match:${me}`, 20, HOUR)) {
    return res.status(429).json({ error: 'too_many_requests' });
  }

  const input = req.body && Array.isArray(req.body.numbers) ? req.body.numbers : [];
  const numbers = [...new Set(input.filter((n) => typeof n === 'string' && PHONE_RE.test(n)))].slice(0, 500);
  if (numbers.length === 0) return res.json({ registered: [] });

  try {
    const refs = numbers.map((n) => db.collection('users').doc(n));
    const snaps = await db.getAll(...refs);
    res.json({ registered: snaps.filter((s) => s.exists).map((s) => s.id) });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'server_error' });
  }
});

// Delete the signed-in person's account and everything we store about them
app.post('/delete-account', async (req, res) => {
  const decoded = await verify(req);
  if (!decoded || !decoded.phone_number) return res.status(401).json({ error: 'not_signed_in' });
  const phone = decoded.phone_number;
  if (!hit(`delete:${phone}`, 3, HOUR)) {
    return res.status(429).json({ error: 'too_many_requests' });
  }

  try {
    await Promise.all([
      db.collection('users').doc(phone).delete(),
      db.collection('tokens').doc(phone).delete(),
    ]);
    try {
      await admin.auth().deleteUser(decoded.uid);
    } catch (e) {
      if (e.code !== 'auth/user-not-found') throw e; // already gone is fine
    }
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'server_error' });
  }
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`call server on :${port}`));
