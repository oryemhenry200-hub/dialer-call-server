// Call server: checks who is calling, creates a private call room, and rings the other phone.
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

async function makeToken(identity, room) {
  const at = new AccessToken(LIVEKIT_API_KEY, LIVEKIT_API_SECRET, { identity, ttl: '15m' });
  at.addGrant({ roomJoin: true, room, canPublish: true, canSubscribe: true });
  return at.toJwt();
}

const app = express();
app.use(express.json());

// Used to check the server is awake
app.get('/', (_req, res) => res.send('ok'));

app.post('/call', async (req, res) => {
  // 1. Who is calling? Only signed-in app users are allowed.
  let from;
  try {
    const idToken = (req.headers.authorization || '').replace(/^Bearer /, '');
    const decoded = await getAuth().verifyIdToken(idToken);
    from = decoded.phone_number;
    if (!from) return res.status(401).json({ error: 'no_phone_number' });
  } catch (e) {
    return res.status(401).json({ error: 'not_signed_in' });
  }

  // 2. Who are they calling?
  const to = req.body && req.body.to;
  if (typeof to !== 'string' || !/^\+\d{8,15}$/.test(to)) {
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

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`call server on :${port}`));
