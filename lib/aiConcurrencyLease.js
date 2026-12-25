const crypto = require('crypto');
const { positiveInteger } = require('./aiUsageLimiter');
const { reportAiGuardFailure } = require('./aiGuardDiagnostics');

const STATE_ID = 'ai:global-concurrency';

function unavailable() {
  const error = new Error('AI service is temporarily unavailable.');
  error.status = 503;
  return error;
}

function createAiConcurrencyLeaseManager({ StateModel, isDatabaseReady, env = process.env, now = () => Date.now(), randomId = () => crypto.randomUUID() }) {
  const maxConcurrent = positiveInteger(env.AI_MAX_CONCURRENT_REQUESTS, 8, 1, 1000);
  const leaseMs = positiveInteger(env.AI_CONCURRENCY_LEASE_MS, 45 * 1000, 1000, 5 * 60 * 1000);
  const allowTestFallback = env.NODE_ENV === 'test' && env.ALLOW_EPHEMERAL_AI_LEASES_FOR_TESTS === 'true';
  const testLeases = new Map();

  function cleanTestLeases(timestamp) {
    for (const [id, expiresAt] of testLeases) {
      if (expiresAt <= timestamp) testLeases.delete(id);
    }
  }

  async function acquireFromTestFallback(timestamp) {
    cleanTestLeases(timestamp);
    if (testLeases.size >= maxConcurrent) return { allowed: false, retryAfter: 1 };
    const id = randomId();
    const expiresAt = new Date(timestamp + leaseMs);
    testLeases.set(id, expiresAt.getTime());
    return { allowed: true, lease: { id, expiresAt }, retryAfter: 1 };
  }

  function activeLeaseFilter(timestamp) {
    return {
      $filter: {
        input: { $ifNull: ['$leases', []] },
        as: 'lease',
        cond: { $gt: ['$$lease.expiresAt', new Date(timestamp)] },
      },
    };
  }

  async function acquire() {
    const timestamp = now();
    if (!isDatabaseReady()) {
      if (allowTestFallback) return acquireFromTestFallback(timestamp);
      throw unavailable();
    }

    const id = randomId();
    const expiresAt = new Date(timestamp + leaseMs);
    const activeLeases = activeLeaseFilter(timestamp);
    try {
      // Upsert only establishes the coordination document. The following
      // conditional update is the atomic capacity check and lease claim.
      await StateModel.updateOne(
        { _id: STATE_ID },
        { $setOnInsert: { leases: [], updatedAt: new Date(timestamp) } },
        { upsert: true },
      );
      const claimed = await StateModel.findOneAndUpdate(
        {
          _id: STATE_ID,
          $expr: { $lt: [{ $size: activeLeases }, maxConcurrent] },
        },
        [{
          $set: {
            leases: { $concatArrays: [activeLeases, [{ id, expiresAt }]] },
            updatedAt: new Date(timestamp),
          },
        }],
        { new: true, updatePipeline: true },
      );
      if (!claimed) return { allowed: false, retryAfter: 1 };
      return { allowed: true, lease: { id, expiresAt }, retryAfter: 1 };
    } catch (cause) {
      reportAiGuardFailure('lease', cause);
      throw unavailable();
    }
  }

  async function release(lease) {
    if (!lease?.id) return;
    if (!isDatabaseReady()) {
      if (allowTestFallback) testLeases.delete(lease.id);
      return;
    }
    try {
      await StateModel.updateOne(
        { _id: STATE_ID },
        { $pull: { leases: { id: lease.id } }, $set: { updatedAt: new Date(now()) } },
      );
    } catch (_) {
      // The bounded expiration remains the fail-safe when a request finishes
      // while the database is briefly unavailable.
    }
  }

  async function renew(lease) {
    if (!lease?.id) return null;
    const timestamp = now();
    const expiresAt = new Date(timestamp + leaseMs);
    if (!isDatabaseReady()) {
      if (!allowTestFallback) throw unavailable();
      const previous = testLeases.get(lease.id);
      if (!previous || previous <= timestamp) return null;
      testLeases.set(lease.id, expiresAt.getTime());
      return { id: lease.id, expiresAt };
    }
    try {
      const result = await StateModel.updateOne(
        { _id: STATE_ID, leases: { $elemMatch: { id: lease.id, expiresAt: { $gt: new Date(timestamp) } } } },
        { $set: { 'leases.$.expiresAt': expiresAt, updatedAt: new Date(timestamp) } },
      );
      return result.matchedCount === 1 ? { id: lease.id, expiresAt } : null;
    } catch (cause) {
      reportAiGuardFailure('lease-renewal', cause);
      throw unavailable();
    }
  }

  return { acquire, renew, release, leaseMs, maxConcurrent };
}

module.exports = { createAiConcurrencyLeaseManager, STATE_ID };
