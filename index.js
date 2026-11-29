// Call server: checks who is calling, creates a private call room, and rings the other phone.
// Also tells the app which of a person's contacts use the app.
// Secrets come from environment variables set on Render, never written in this file:
//   LIVEKIT_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET, FIREBASE_SERVICE_ACCOUNT
import express from 'express';
import { initializeApp, cert } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getFirestore } from 'firebase-admin/firestore';
import { getMessaging } from 'firebase-admin/messaging';
import { AccessToken } from 'livekit-server-sdk';
import crypto from 'crypto';

const { LIVEKIT_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET, FIREBASE_SERVICE_ACCOUNT } = process.env;
for (const [k, v] of Object.entries({ LIVEKIT_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET, FIREBASE_SERVICE_ACCOUNT })) {
  if (!v) { console.error(`Missing environment variable: ${k}`); process.exit(1); }
}

initializeApp({ credential: cert(JSON.parse(FIREBASE_SERVICE_ACCOUNT)) });
const db = getFirestore();

const PHONE_RE = /^\+\d{8,15}$/;

async function makeToken(identity, room) {
  const at = new AccessToken(LIVEKIT_API_KEY, LIVEKIT_API_SECRET, { identity, ttl: '15m' });
  at.addGrant({ roomJoin: true, room, canPublish: true, canSubscribe: true });
  return at.toJwt();
}

/** Returns the caller's verified phone number, or null if they are not signed in. */
async function authenticate(req) {
  try {
    const idToken = (req.headers.authorization || '').replace(/^Bearer /, '');
    const decoded = await getAuth().verifyIdToken(idToken);
    return decoded.phone_number || null;
  } catch (e) {
    return null;
  }
}

const app = express();
app.use(express.json({ limit: '100kb' }));

// Used to check the server is awake
app.get('/', (_req, res) => res.send('ok'));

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

  try {
    const snap = await db.collection('users').doc(to).get();
    const fcmToken = snap.exists ? snap.data().fcmToken : null;
    if (!fcmToken) return res.status(404).json({ error: 'not_available' });

    // 3. Make a private room and one pass for each person
    const room = 'call_' + crypto.randomUUID();
    const [callerToken, calleeToken] = await Promise.all([
      makeToken(from, room),
      makeToken(to, room),
    ]);

    // 4. Ring the other phone
    try {
      await getMessaging().send({
        token: fcmToken,
        data: { type: 'incoming_call', caller: from, room, url: LIVEKIT_URL, token: calleeToken },
        android: { priority: 'high', ttl: 45000 },
      });
    } catch (e) {
      if (e.code === 'messaging/registration-token-not-registered') {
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

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`call server on :${port}`));
