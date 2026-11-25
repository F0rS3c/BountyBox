/**
 * In-memory per-IP rate limiter:
 * - Max 20 tool runs per minute per IP
 * - Max 1 heavy scan per 10 seconds per IP
 */
const generalBuckets = new Map();
const heavyBuckets = new Map();

const GENERAL_WINDOW_MS = 60 * 1000;
const GENERAL_MAX = 20;
const HEAVY_COOLDOWN_MS = 10 * 1000;

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

function cleanupOldTimestamps(arr, cutoff) {
  while (arr.length > 0 && arr[0] < cutoff) {
    arr.shift();
  }
}

function rateLimitMiddleware({ heavy = false } = {}) {
  return (req, res, next) => {
    const ip = getClientIp(req);
    const now = Date.now();

    // General limit: 20/min
    let timestamps = generalBuckets.get(ip);
    if (!timestamps) {
      timestamps = [];
      generalBuckets.set(ip, timestamps);
    }
    cleanupOldTimestamps(timestamps, now - GENERAL_WINDOW_MS);

    if (timestamps.length >= GENERAL_MAX) {
      return res.status(429).json({
        status: 'error',
        summary: 'Rate limit exceeded: max 20 tool runs per minute per IP.',
        findings: []
      });
    }

    // Heavy scan limit: 1 per 10s
    if (heavy) {
      const lastHeavy = heavyBuckets.get(ip) || 0;
      const elapsed = now - lastHeavy;
      if (elapsed < HEAVY_COOLDOWN_MS) {
        const waitSec = Math.ceil((HEAVY_COOLDOWN_MS - elapsed) / 1000);
        return res.status(429).json({
          status: 'error',
          summary: `Heavy scan rate limit: please wait ${waitSec}s (max 1 heavy scan per 10 seconds).`,
          findings: []
        });
      }
      heavyBuckets.set(ip, now);
    }

    timestamps.push(now);
    next();
  };
}

module.exports = { rateLimitMiddleware };
