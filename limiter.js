// A tiny in-memory rate limiter: allows `max` hits per `windowMs` for each key.
// It resets if the server restarts, which is fine for stopping simple abuse.
const buckets = new Map();
const LONGEST_WINDOW_MS = 60 * 60 * 1000;

export function hit(key, max, windowMs, now = Date.now()) {
  const recent = (buckets.get(key) || []).filter((t) => now - t < windowMs);
  if (recent.length >= max) {
    buckets.set(key, recent);
    return false;
  }
  recent.push(now);
  buckets.set(key, recent);
  return true;
}

// Forget old entries so memory doesn't grow forever
setInterval(() => {
  const now = Date.now();
  for (const [key, times] of buckets) {
    const recent = times.filter((t) => now - t < LONGEST_WINDOW_MS);
    if (recent.length) buckets.set(key, recent);
    else buckets.delete(key);
  }
}, 10 * 60 * 1000).unref();
