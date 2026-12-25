const assert = require('assert');
const { createAiConcurrencyLeaseManager, STATE_ID } = require('../lib/aiConcurrencyLease');
const RealLeaseModel = require('../models/aiConcurrencyLease.model');
const { reportAiGuardFailure } = require('../lib/aiGuardDiagnostics');
const { abortableDelay, providerSignal, startLeaseHeartbeat } = require('../lib/aiRequestLifecycle');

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
      if (query.leases?.$elemMatch) {
        const lease = state.leases.find((item) => item.id === query.leases.$elemMatch.id && item.expiresAt > query.leases.$elemMatch.expiresAt.$gt);
        if (!lease) return { acknowledged: true, matchedCount: 0 };
        lease.expiresAt = update.$set['leases.$.expiresAt'];
        return { acknowledged: true, matchedCount: 1 };
      }
      return { acknowledged: true, matchedCount: 1 };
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
  const renewedLease = sharedModel.state.leases.at(-1);
  clock.value += 1000;
  const renewed = await firstServer.renew(renewedLease);
  assert.ok(renewed);
  clock.value += 1200;
  assert.strictEqual((await secondServer.acquire()).allowed, false, 'renewal keeps a running request inside the shared limit');
  clock.value += 1000;
  assert.strictEqual(await firstServer.renew(renewed), null, 'an expired lease cannot be resurrected');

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
  const originalUpdate = RealLeaseModel.collection.updateOne;
  let actualRenewal;
  RealLeaseModel.collection.updateOne = async (filter, update) => {
    actualRenewal = { filter, update };
    return { acknowledged: true, matchedCount: 1 };
  };
  try {
    const realQueryManager = createAiConcurrencyLeaseManager({ StateModel: RealLeaseModel,
      isDatabaseReady: () => true, now: () => clock.value });
    assert.ok(await realQueryManager.renew({ id: 'mongoose-test' }));
    assert.strictEqual(actualRenewal.filter.leases.$elemMatch.id, 'mongoose-test');
    assert.ok(actualRenewal.update.$set['leases.$.expiresAt'] instanceof Date);
  } finally { RealLeaseModel.collection.updateOne = originalUpdate; }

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

  let tick = 0, nextTimer = 0, lost = 0;
  const timers = new Map();
  const schedule = (fn, delay) => { const id = ++nextTimer; timers.set(id, { at: tick + delay, fn }); return id; };
  const cancel = (id) => timers.delete(id);
  async function advance(to) {
    while (true) {
      const due = [...timers.entries()].filter(([, task]) => task.at <= to).sort((a, b) => a[1].at - b[1].at)[0];
      if (!due) break;
      timers.delete(due[0]); tick = due[1].at; await due[1].fn();
    }
    tick = to;
  }
  let renewals = 0;
  const stop = startLeaseHeartbeat({ manager: { leaseMs: 3000, renew: async () => ({ id: 'x', expiresAt: new Date(tick + 3000) }) },
    lease: { id: 'x', expiresAt: new Date(3000) }, onLost: () => { lost += 1; }, now: () => tick,
    schedule: (fn, delay) => schedule(async () => { renewals += 1; await fn(); }, delay), cancel });
  await advance(3500);
  assert.ok(renewals >= 3);
  assert.strictEqual(lost, 0);
  stop();
  assert.strictEqual(timers.size, 0);

  tick = 0; timers.clear();
  startLeaseHeartbeat({ manager: { leaseMs: 3000, renew: async () => null },
    lease: { id: 'x', expiresAt: new Date(3000) }, onLost: () => { lost += 1; }, now: () => tick, schedule, cancel });
  await advance(1000);
  assert.strictEqual(lost, 1, 'failed renewal stops the in-flight request');
  tick = 0; timers.clear();
  startLeaseHeartbeat({ manager: { leaseMs: 3000, renew: () => new Promise(() => {}) },
    lease: { id: 'x', expiresAt: new Date(3000) }, onLost: () => { lost += 1; }, now: () => tick, schedule, cancel });
  const renewalTask = [...timers.entries()].sort((a, b) => a[1].at - b[1].at)[0];
  timers.delete(renewalTask[0]); tick = renewalTask[1].at; renewalTask[1].fn();
  await advance(2400);
  assert.strictEqual(lost, 2, 'watchdog stops the request even when renewal hangs');
  const controller = new AbortController();
  const combined = providerSignal(controller.signal, 5000);
  const waiting = abortableDelay(5000, controller.signal);
  controller.abort();
  assert.ok(combined.aborted);
  await assert.rejects(waiting, (error) => error.name === 'AbortError');

  console.log('Shared atomic AI concurrency leases and fail-closed behavior verified.');
}

run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
