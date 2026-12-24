const assert = require('assert');
const { createAiUsageLimiter } = require('../lib/aiUsageLimiter');

async function run() {
  let count = 0;
  let receivedKey = '';
  const limiter = createAiUsageLimiter({
    RateLimitModel: {
      findOneAndUpdate(query) {
        receivedKey = query._id;
        count += 1;
        return { lean: async () => ({ count }) };
      },
    },
    isDatabaseReady: () => true,
    env: { AI_RATE_LIMIT_PER_MINUTE: '1', AI_RATE_LIMIT_WINDOW_MS: '60000' },
    now: () => Date.parse('2026-01-01T00:00:00.000Z'),
  });
  assert.strictEqual((await limiter.consume({ ip: '203.0.113.10', apiKey: 'secret-key' })).allowed, true);
  assert.strictEqual((await limiter.consume({ ip: '203.0.113.10', apiKey: 'secret-key' })).allowed, false);
  assert.ok(receivedKey.startsWith('ai:'));
  assert.ok(!receivedKey.includes('secret-key'));

  const failClosedLimiter = createAiUsageLimiter({
    RateLimitModel: {},
    isDatabaseReady: () => false,
    env: { NODE_ENV: 'production' },
  });
  await assert.rejects(
    () => failClosedLimiter.consume({ ip: '203.0.113.10', apiKey: 'secret-key' }),
    (error) => error.status === 503,
  );

  const testFallbackLimiter = createAiUsageLimiter({
    RateLimitModel: {},
    isDatabaseReady: () => false,
    env: { NODE_ENV: 'test', ALLOW_EPHEMERAL_AI_LIMITS_FOR_TESTS: 'true', AI_RATE_LIMIT_PER_MINUTE: '1' },
  });
  assert.strictEqual((await testFallbackLimiter.consume({ ip: '203.0.113.10', apiKey: 'secret-key' })).allowed, true);
  assert.strictEqual((await testFallbackLimiter.consume({ ip: '203.0.113.10', apiKey: 'secret-key' })).allowed, false);

  console.log('Shared Mongo-backed AI quota behavior and fail-closed fallback verified.');
}

run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
