const assert = require('assert');
const { createRequestLimits, getTrustedProxyHops, isAuthAttempt, limitAuth } = require('../lib/requestLimits');

function model() {
  const counts = new Map();
  return { counts, findOneAndUpdate(query) {
    const next = (counts.get(query._id) || 0) + 1;
    counts.set(query._id, next);
    return { lean: async () => ({ count: next }) };
  } };
}
function res() {
  return { statusCode: 200, headers: {}, set(name, value) { this.headers[name] = value; return this; },
    status(value) { this.statusCode = value; return this; }, json(body) { this.body = body; return this; } };
}
async function run() {
  const shared = model();
  const env = { AI_RATE_LIMIT_PER_MINUTE: '2', AI_IP_LIMIT_PER_MINUTE: '100', AUTH_ACCOUNT_LIMIT_PER_WINDOW: '2', AUTH_IP_LIMIT_PER_MINUTE: '2' };
  const first = createRequestLimits({ Model: shared, isDatabaseReady: () => true, env });
  const second = createRequestLimits({ Model: shared, isDatabaseReady: () => true, env });
  assert.strictEqual((await first.consumeAi({ ip: 'test-ip-1', userId: 'account-a' })).allowed, true);
  assert.strictEqual((await second.consumeAi({ ip: 'test-ip-2', userId: 'account-a' })).allowed, true);
  assert.strictEqual((await first.consumeAi({ ip: 'test-ip-3', userId: 'account-a' })).allowed, false,
    'changing IP must not reset the account quota');
  assert.strictEqual((await first.consumeAuthAccount('Learner')).allowed, true);
  assert.strictEqual((await second.consumeAuthAccount('learner')).allowed, true);
  assert.strictEqual((await first.consumeAuthAccount('LEARNER')).allowed, false);
  assert.strictEqual((await first.consumeAuthIp('test-ip')).allowed, true);
  assert.strictEqual((await second.consumeAuthIp('test-ip')).allowed, true);
  assert.strictEqual((await first.consumeAuthIp('test-ip')).allowed, false);
  assert.ok([...shared.counts.keys()].every((key) => !key.includes('account-a') && !key.includes('test-ip')));

  const ipLimited = createRequestLimits({ Model: model(), isDatabaseReady: () => true,
    env: { AI_RATE_LIMIT_PER_MINUTE: '100', AI_IP_LIMIT_PER_MINUTE: '2' } });
  assert.strictEqual((await ipLimited.consumeAi({ ip: 'shared-ip', userId: 'one' })).allowed, true);
  assert.strictEqual((await ipLimited.consumeAi({ ip: 'shared-ip', userId: 'two' })).allowed, true);
  assert.strictEqual((await ipLimited.consumeAi({ ip: 'shared-ip', userId: 'three' })).allowed, false,
    'new accounts must not reset the IP quota');

  const unavailable = createRequestLimits({ Model: {}, isDatabaseReady: () => false, env: { NODE_ENV: 'production', ALLOW_EPHEMERAL_AUTH_LIMITS_FOR_TESTS: 'true' } });
  await assert.rejects(() => unavailable.consumeAuthIp('test'), (error) => error.status === 503);
  await assert.rejects(() => unavailable.consumeAi({ ip: 'test', userId: 'user' }), (error) => error.status === 503);
  const failedResponse = res();
  await limitAuth(unavailable, 'ip')({ method: 'POST', path: '/login', ip: 'test' }, failedResponse, () => assert.fail('must fail closed'));
  assert.strictEqual(failedResponse.statusCode, 503);
  assert.strictEqual(isAuthAttempt({ method: 'POST', path: '/LOGIN/' }), true);
  assert.strictEqual(isAuthAttempt({ method: 'POST', path: '/logout' }), false);
  assert.strictEqual(getTrustedProxyHops({}), 0);
  assert.strictEqual(getTrustedProxyHops({ TRUST_PROXY_HOPS: '1' }), 1);
  assert.throws(() => getTrustedProxyHops({ TRUST_PROXY_HOPS: 'true' }));
  console.log('Shared account and IP limits, auth guards and proxy defaults verified.');
}
run().catch((error) => { console.error(error); process.exitCode = 1; });
