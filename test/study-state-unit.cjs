const assert = require('assert');
const http = require('http');
const express = require('express');
const StudyState = require('../models/studyState.model');
const { createStudyStateRouter, validState } = require('../routes/studyState');

const state = { bookmarks: [{ id: 'a', title: 'Example' }], dailyGoals: [], studyStreak: 1 };
const userA = '507f1f77bcf86cd799439011';
const userB = '507f1f77bcf86cd799439012';
const claimId = '12345678-1234-4234-8234-123456789abc';
const states = new Map();
const imports = new Map();
const quotas = new Map();
let ready = true;

const StateModel = {
  findById(id) { return { lean: async () => states.get(id) || null }; },
  findOneAndUpdate(filter, update) {
    return { lean: async () => {
      const existing = states.get(filter._id);
      if (existing && existing.revision !== filter.revision) {
        if (filter.revision === 0) { const error = new Error('duplicate'); error.code = 11000; throw error; }
        return null;
      }
      if (!existing && filter.revision !== 0) return null;
      const result = { revision: (existing?.revision || 0) + 1, state: update.$set.state,
        appliedImports: [...new Set([...(existing?.appliedImports || []), ...(update.$addToSet ? [update.$addToSet.appliedImports] : [])])] };
      states.set(filter._id, result);
      return result;
    } };
  },
};
const ImportQuotaModel = {
  async updateOne(filter) { if (!quotas.has(filter._id)) quotas.set(filter._id, new Set()); },
  async findOneAndUpdate(filter, update) {
    const claims = quotas.get(filter._id);
    const claim = update.$addToSet.claims;
    if (!claims.has(claim) && claims.size >= 20) return null;
    claims.add(claim);
    return { claims: [...claims] };
  },
};
const ImportModel = {
  async updateOne(filter, update) {
    if (!imports.has(filter._id)) imports.set(filter._id, { _id: filter._id, ...update.$setOnInsert, createdAt: new Date() });
  },
  find(filter) {
    const chain = { select: () => chain, sort: () => chain, limit: () => chain,
      lean: async () => [...imports.values()].filter((item) => item.owner === filter.owner) };
    return chain;
  },
  findOne(filter) { return { lean: async () => {
    const record = imports.get(filter._id);
    return record?.owner === filter.owner ? record : null;
  } }; },
};

function request(port, method, path, user, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port, path, method,
      headers: { ...(user ? { 'x-test-user': user } : {}), 'content-type': 'application/json' } }, (res) => {
      let raw = ''; res.setEncoding('utf8'); res.on('data', (part) => { raw += part; });
      res.on('end', () => resolve({ status: res.statusCode, body: raw ? JSON.parse(raw) : null }));
    });
    req.on('error', reject);
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}

async function run() {
  assert.ok(validState(state));
  assert.ok(!validState({ ...state, authToken: 'not-allowed' }));
  assert.ok(!validState(JSON.parse('{"bookmarks":[{"__proto__":{"x":1}}]}')));
  assert.ok(!validState({ bookmarks: 'invalid' }));
  assert.ok(!validState({ bookmarks: ['x'.repeat(4 * 1024 * 1024)] }));

  // Check actual Mongoose update construction without a database connection.
  const oldUpdate = StudyState.collection.findOneAndUpdate;
  let observedUpdate;
  StudyState.collection.findOneAndUpdate = async (_query, update) => {
    observedUpdate = update;
    return { _id: userA, revision: 1, state: JSON.stringify(state) };
  };
  try {
    await StudyState.findOneAndUpdate({ _id: userA, revision: 0 },
      { $set: { state: JSON.stringify(state) }, $inc: { revision: 1 } },
      { returnDocument: 'after', upsert: true, setDefaultsOnInsert: false, runValidators: true }).lean();
    assert.strictEqual(observedUpdate.$inc.revision, 1);
    assert.strictEqual(observedUpdate.$set.state, JSON.stringify(state));
    assert.ok(!observedUpdate.$setOnInsert?.revision);
    await StudyState.findOneAndUpdate({ _id: userA, revision: 0, appliedImports: { $ne: claimId } },
      { $set: { state: JSON.stringify(state) }, $inc: { revision: 1 }, $addToSet: { appliedImports: claimId } },
      { returnDocument: 'after', upsert: true, setDefaultsOnInsert: false, runValidators: true }).lean();
    assert.strictEqual(observedUpdate.$addToSet.appliedImports, claimId);
    assert.ok(!observedUpdate.$setOnInsert?.appliedImports);
  } finally { StudyState.collection.findOneAndUpdate = oldUpdate; }

  const app = express();
  app.use(express.json({ limit: '5mb' }));
  app.use((req, _res, next) => { if (req.get('x-test-user')) req.auth = { userId: req.get('x-test-user') }; next(); });
  app.use('/study-state', createStudyStateRouter({ StateModel, ImportModel, ImportQuotaModel, isDatabaseReady: () => ready }));
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  try {
    const port = server.address().port;
    assert.strictEqual((await request(port, 'GET', '/study-state', null)).status, 401);
    assert.strictEqual((await request(port, 'POST', '/study-state', userA, { revision: 0, state, owner: userB })).status, 200);
    assert.deepStrictEqual((await request(port, 'GET', '/study-state', userB)).body, { revision: 0, state: null, appliedImports: [] });
    assert.strictEqual((await request(port, 'GET', '/study-state', userA)).body.state.bookmarks[0].title, 'Example');
    assert.strictEqual((await request(port, 'POST', '/study-state', userA, { revision: 0, state })).status, 409);
    assert.strictEqual((await request(port, 'POST', '/study-state', userA, { revision: 1, state })).body.revision, 2);
    assert.strictEqual((await request(port, 'POST', '/study-state/imports', userA, { claimId, state })).status, 204);
    assert.strictEqual((await request(port, 'POST', '/study-state/imports', userA, { claimId, state })).status, 204);
    assert.strictEqual((await request(port, 'POST', '/study-state', userA, { revision: 2, state, importId: claimId })).status, 200);
    assert.deepStrictEqual((await request(port, 'GET', '/study-state', userA)).body.appliedImports, [claimId]);
    assert.strictEqual((await request(port, 'GET', `/study-state/imports/${claimId}`, userB)).status, 404);
    assert.strictEqual((await request(port, 'GET', `/study-state/imports/${claimId}`, userA)).body.state.bookmarks[0].id, 'a');
    assert.strictEqual((await request(port, 'GET', '/study-state/imports', userB)).body.imports.length, 0);
    ready = false;
    assert.strictEqual((await request(port, 'GET', '/study-state', userA)).status, 503);
  } finally { await new Promise((resolve) => server.close(resolve)); }
  console.log('Owner-scoped study state, revisions, imports, and fail-closed behavior verified.');
}

run().catch((error) => { console.error(error); process.exitCode = 1; });
