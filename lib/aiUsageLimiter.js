const crypto = require('crypto');
const { reportAiGuardFailure } = require('./aiGuardDiagnostics');

function positiveInteger(value, fallback, minimum = 1, maximum = Number.MAX_SAFE_INTEGER) {
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) ? Math.min(Math.max(parsed, minimum), maximum) : fallback;
}

function createAiUsageLimiter({ RateLimitModel, isDatabaseReady, env = process.env, now = () => Date.now() }) {
  const windowMs = positiveInteger(env.AI_RATE_LIMIT_WINDOW_MS, 60 * 1000, 1000, 60 * 60 * 1000);
  const maxRequests = positiveInteger(env.AI_RATE_LIMIT_PER_MINUTE, 12, 1, 1000);
  const allowTestFallback = env.NODE_ENV === 'test' && env.ALLOW_EPHEMERAL_AI_LIMITS_FOR_TESTS === 'true';
  const testBuckets = new Map();

  function identity(ip, apiKey) {
    return crypto.createHash('sha256').update(`${ip || 'unknown'}\n${apiKey}`).digest('hex');
  }

  function bucketDetails(ip, apiKey, timestamp = now()) {
    const startedAt = Math.floor(timestamp / windowMs) * windowMs;
    return {
      key: `ai:${startedAt}:${identity(ip, apiKey)}`,
      startedAt,
      expiresAt: new Date(startedAt + windowMs),
    };
  }

  function retryAfterSeconds(startedAt, timestamp = now()) {
    return Math.max(1, Math.ceil((windowMs - (timestamp - startedAt)) / 1000));
  }

  function cleanTestBuckets(timestamp) {
    if (testBuckets.size < 100) return;
    for (const [key, bucket] of testBuckets) {
      if (bucket.expiresAt <= timestamp) testBuckets.delete(key);
    }
  }

  async function consumeFromTestBucket(details, timestamp) {
    cleanTestBuckets(timestamp);
    const bucket = testBuckets.get(details.key) || { count: 0, expiresAt: details.expiresAt.getTime() };
    bucket.count += 1;
    testBuckets.set(details.key, bucket);
    return {
      allowed: bucket.count <= maxRequests,
      retryAfter: retryAfterSeconds(details.startedAt, timestamp),
    };
  }

  async function consume({ ip, apiKey }) {
    const timestamp = now();
    const details = bucketDetails(ip, apiKey, timestamp);
    if (!isDatabaseReady()) {
      if (allowTestFallback) return consumeFromTestBucket(details, timestamp);
      const error = new Error('AI service is temporarily unavailable.');
      error.status = 503;
      throw error;
    }

    try {
      const bucket = await RateLimitModel.findOneAndUpdate(
        { _id: details.key },
        { $inc: { count: 1 }, $setOnInsert: { expiresAt: details.expiresAt } },
        { new: true, upsert: true, setDefaultsOnInsert: true },
      ).lean();
      return {
        allowed: bucket.count <= maxRequests,
        retryAfter: retryAfterSeconds(details.startedAt, timestamp),
      };
    } catch (cause) {
      reportAiGuardFailure('quota', cause);
      const error = new Error('AI service is temporarily unavailable.');
      error.status = 503;
      throw error;
    }
  }

  return { bucketDetails, consume, identity, maxRequests, windowMs };
}

module.exports = { createAiUsageLimiter, positiveInteger };
