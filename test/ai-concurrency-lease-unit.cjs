const assert = require('assert');
const { createAiConcurrencyLeaseManager, STATE_ID } = require('../lib/aiConcurrencyLease');
const RealLeaseModel = require('../models/aiConcurrencyLease.model');
const { reportAiGuardFailure } = require('../lib/aiGuardDiagnostics');

function createSharedStateModel(clock) {
  const state = { leases: [] };
  return {
    state,
    async updateOne(query, update, options = {}) {
      assert.strictEqual(query._id, STATE_ID);
      if (options.upsert && !state.created) {
        state.created = true;
        state.leases = update.$setOnInsert.leases;
      }
      if (update.$pull?.leases?.id) {
        state.leases = state.leases.filter((lease) => lease.id !== update.$pull.leases.id);
      }
      return { acknowledged: true };
    },
    async findOneAndUpdate(query, pipeline) {
      assert.strictEqual(query._id, STATE_ID);
      const active = state.leases.filter((lease) => lease.expiresAt.getTime() > clock.value);
      const limit = query.$expr.$lt[1];
      if (active.length >= limit) return null;
      const newLease = pipeline[0].$set.leases.$concatArrays[1][0];
      state.leases = [...active, newLease];
      return { _id: STATE_ID, leases: state.leases };
    },
  };
}

async function run() {
  const previousError = console.error;
  let diagnostic = '';
  try {
    console.error = (message) => { diagnostic = message; };
    reportAiGuardFailure('lease', { name: 'MongoServerError', code: 13, message: 'private credential and database address', stack: 'Error: private credential\n    at /private/address/aiConcurrencyLease.js:42:7' });
  } finally {
    console.error = previousError;
  }
  assert.strictEqual(diagnostic, '[AI_GUARD] lease: MongoServerError, code 13, at aiConcurrencyLease.js:42:7');
  assert.doesNotMatch(diagnostic, /credential|database address|private\/address/);
  const clock = { value: Date.parse('2026-12-23T00:00:00.000Z') };
  let sequence = 0;
  const sharedModel = createSharedStateModel(clock);
  const options = {
    StateModel: sharedModel,
    isDatabaseReady: () => true,
    env: { AI_MAX_CONCURRENT_REQUESTS: '1', AI_CONCURRENCY_LEASE_MS: '2000' },
    now: () => clock.value,
    randomId: () => `lease-${++sequence}`,
  };
  const firstServer = createAiConcurrencyLeaseManager(options);
  const secondServer = createAiConcurrencyLeaseManager(options);

  const first = await firstServer.acquire();
  assert.strictEqual(first.allowed, true);
  const blocked = await secondServer.acquire();
  assert.strictEqual(blocked.allowed, false, 'second server must observe the first server lease');
  await firstServer.release(first.lease);
  assert.strictEqual((await secondServer.acquire()).allowed, true, 'release must make shared capacity available');

  clock.value += 3000;
  assert.strictEqual((await firstServer.acquire()).allowed, true, 'expired abandoned leases must not hold capacity');

  // Exercise Mongoose's real query construction: mocks alone do not enforce
  // its update-pipeline opt-in. No database connection is required.
  const mongooseCompatible = createAiConcurrencyLeaseManager({
    StateModel: {
      async updateOne() { return { acknowledged: true }; },
      async findOneAndUpdate(filter, pipeline, queryOptions) {
        const query = RealLeaseModel.findOneAndUpdate(filter, pipeline, queryOptions);
        assert.ok(Array.isArray(query.getUpdate()));
        return { _id: STATE_ID };
      },
    },
    isDatabaseReady: () => true,
  });
  assert.strictEqual((await mongooseCompatible.acquire()).allowed, true, 'lease claim must be accepted by the installed Mongoose version');

  const failClosed = createAiConcurrencyLeaseManager({
    StateModel: sharedModel,
    isDatabaseReady: () => false,
    env: { NODE_ENV: 'production' },
  });
  await assert.rejects(() => failClosed.acquire(), (error) => error.status === 503);

  const testFallback = createAiConcurrencyLeaseManager({
    StateModel: sharedModel,
    isDatabaseReady: () => false,
    env: { NODE_ENV: 'test', ALLOW_EPHEMERAL_AI_LEASES_FOR_TESTS: 'true', AI_MAX_CONCURRENT_REQUESTS: '1' },
    randomId: () => `test-${++sequence}`,
  });
  const testLease = await testFallback.acquire();
  assert.strictEqual(testLease.allowed, true);
  assert.strictEqual((await testFallback.acquire()).allowed, false);
  await testFallback.release(testLease.lease);
  assert.strictEqual((await testFallback.acquire()).allowed, true);

  console.log('Shared atomic AI concurrency leases and fail-closed behavior verified.');
}

run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
