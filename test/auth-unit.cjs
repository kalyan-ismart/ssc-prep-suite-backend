const assert = require('assert');
const {
  authenticateThen,
  createRequireAuthenticatedUser,
  createSession,
  getBearerToken,
  hashPassword,
  hashToken,
  normalizeUsername,
  sessionTtlMs,
  validatePassword,
  verifyPassword,
} = require('../lib/auth');
const User = require('../models/user.model');
const { findUserForLogin } = require('../routes/auth');
const { isValidObjectId, ownershipFilter, validateModuleInput } = require('../routes/modules');

function response() {
  return {
    statusCode: 200,
    body: null,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
}

async function run() {
  assert.strictEqual(normalizeUsername('  learner_01  '), 'learner_01');
  assert.throws(() => normalizeUsername('no spaces allowed'));
  assert.throws(() => validatePassword('short'));
  assert.throws(() => validatePassword('1234567'));
  assert.strictEqual(validatePassword('12345678'), '12345678');
  assert.strictEqual(sessionTtlMs({ SESSION_TTL_HOURS: '99999' }), 30 * 24 * 60 * 60 * 1000);

  const passwordHash = await hashPassword('correct horse battery staple');
  assert.ok(await verifyPassword('correct horse battery staple', passwordHash));
  assert.ok(!(await verifyPassword('incorrect password', passwordHash)));

  const session = createSession({ SESSION_TTL_HOURS: '1' }, new Date('2026-01-01T00:00:00.000Z'));
  assert.match(session.token, /^[A-Za-z0-9_-]{32,}$/);
  assert.strictEqual(session.tokenHash, hashToken(session.token));
  assert.strictEqual(session.expiresAt.toISOString(), '2026-01-01T01:00:00.000Z');
  assert.strictEqual(getBearerToken({ headers: { authorization: `Bearer ${session.token}` } }), session.token);
  assert.strictEqual(getBearerToken({ headers: { authorization: 'Basic no' } }), '');

  const fakeUser = {
    _id: '507f1f77bcf86cd799439011',
    username: 'learner_01',
    sessions: [{ tokenHash: session.tokenHash, expiresAt: new Date('2099-01-01T00:00:00.000Z') }],
  };
  let receivedQuery;
  const middleware = createRequireAuthenticatedUser({
    User: {
      findOne(query) {
        receivedQuery = query;
        return { select: async () => fakeUser };
      },
    },
    isDatabaseReady: () => true,
  });
  const req = { headers: { authorization: `Bearer ${session.token}` } };
  const res = response();
  let nextCalled = false;
  await middleware(req, res, () => { nextCalled = true; });
  assert.ok(nextCalled);
  assert.strictEqual(req.auth.userId, fakeUser._id);
  assert.deepStrictEqual(receivedQuery.sessions.$elemMatch.tokenHash, session.tokenHash);

  // Exercise Mongoose's actual projection construction without connecting to a database.
  const originalFindOne = User.collection.findOne;
  let projection;
  User.collection.findOne = async (_query, options) => {
    projection = options.projection;
    return fakeUser;
  };
  try {
    const databaseMiddleware = createRequireAuthenticatedUser({ User, isDatabaseReady: () => true });
    const databaseReq = { headers: { authorization: `Bearer ${session.token}` } };
    let databaseNext = false;
    await databaseMiddleware(databaseReq, response(), (error) => {
      if (error) throw error;
      databaseNext = true;
    });
    assert.ok(databaseNext);
    assert.strictEqual(databaseReq.auth.userId, fakeUser._id);
    assert.deepStrictEqual(projection, { _id: 1, username: 1, 'sessions.tokenHash': 1, 'sessions.expiresAt': 1 });

    const loginUser = await findUserForLogin(User, fakeUser.username);
    assert.ok(!projection || projection['sessions.tokenHash'] !== 0);
    assert.strictEqual(loginUser.sessions[0].tokenHash, session.tokenHash);
  } finally {
    User.collection.findOne = originalFindOne;
  }

  const missingSessionResponse = response();
  const missingSessionAuth = createRequireAuthenticatedUser({
    User: { findOne: () => ({ select: async () => ({ ...fakeUser, sessions: [] }) }) },
    isDatabaseReady: () => true,
  });
  await missingSessionAuth({ headers: { authorization: `Bearer ${session.token}` } }, missingSessionResponse,
    () => assert.fail('An absent session must not authenticate'));
  assert.strictEqual(missingSessionResponse.statusCode, 401);

  const authError = new Error('database unavailable');
  let forwardedError;
  let continued = false;
  await authenticateThen((_req, _res, next) => next(authError), {}, response(),
    (error) => { forwardedError = error; }, () => { continued = true; });
  assert.strictEqual(forwardedError, authError);
  assert.strictEqual(continued, false);
  await authenticateThen((_req, _res, next) => next(), {}, response(),
    (error) => { forwardedError = error; }, () => { continued = true; });
  assert.match(forwardedError.message, /did not establish a user/);
  assert.strictEqual(continued, false);

  const missingTokenResponse = response();
  await middleware({ headers: {} }, missingTokenResponse, () => {});
  assert.strictEqual(missingTokenResponse.statusCode, 401);
  assert.deepStrictEqual(ownershipFilter({ userId: 'owner-id' }, 'module-id'), { owner: 'owner-id', _id: 'module-id' });
  assert.deepStrictEqual(ownershipFilter({ isAdmin: true }, 'module-id'), { _id: 'module-id' });
  assert.ok(isValidObjectId('507f1f77bcf86cd799439011'));
  assert.ok(!isValidObjectId('not-a-mongo-id'));
  assert.strictEqual(validateModuleInput({ description: 'Revision', duration: '60', date: '2026-01-01' }).duration, 60);
  assert.throws(() => validateModuleInput({ description: '', duration: 0, date: '2026-01-01' }));

  console.log('Password hashing, bearer sessions, and owner-scoped module guards verified.');
}

run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
