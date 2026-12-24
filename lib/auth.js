const crypto = require('crypto');
const { promisify } = require('util');

const scrypt = promisify(crypto.scrypt);
const PASSWORD_MIN_LENGTH = 8;
const PASSWORD_MAX_LENGTH = 128;
const SESSION_TTL_HOURS = 24 * 7;
const MAX_SESSION_TTL_HOURS = 24 * 30;
const KEY_LENGTH = 64;

function normalizeUsername(value) {
  const username = typeof value === 'string' ? value.trim() : '';
  if (!/^[A-Za-z0-9_.-]{3,50}$/.test(username)) {
    const error = new Error('Username must be 3–50 characters and use only letters, numbers, dots, underscores, or hyphens.');
    error.status = 400;
    throw error;
  }
  return username;
}

function validatePassword(value) {
  const password = typeof value === 'string' ? value : '';
  if (password.length < PASSWORD_MIN_LENGTH || password.length > PASSWORD_MAX_LENGTH) {
    const error = new Error(`Password must be ${PASSWORD_MIN_LENGTH}–${PASSWORD_MAX_LENGTH} characters.`);
    error.status = 400;
    throw error;
  }
  return password;
}

async function hashPassword(password) {
  const safePassword = validatePassword(password);
  const salt = crypto.randomBytes(16);
  const derived = await scrypt(safePassword, salt, KEY_LENGTH);
  return `scrypt$${salt.toString('base64url')}$${derived.toString('base64url')}`;
}

async function verifyPassword(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string') return false;
  const [algorithm, encodedSalt, encodedHash] = storedHash.split('$');
  if (algorithm !== 'scrypt' || !encodedSalt || !encodedHash) return false;

  try {
    const salt = Buffer.from(encodedSalt, 'base64url');
    const expected = Buffer.from(encodedHash, 'base64url');
    const derived = await scrypt(password, salt, expected.length || KEY_LENGTH);
    return expected.length === derived.length && crypto.timingSafeEqual(expected, derived);
  } catch (_) {
    return false;
  }
}

function sessionTtlMs(env = process.env) {
  const configuredHours = Number.parseInt(env.SESSION_TTL_HOURS || String(SESSION_TTL_HOURS), 10);
  const hours = Number.isFinite(configuredHours)
    ? Math.min(Math.max(configuredHours, 1), MAX_SESSION_TTL_HOURS)
    : SESSION_TTL_HOURS;
  return hours * 60 * 60 * 1000;
}

function createSession(env = process.env, now = new Date()) {
  const token = crypto.randomBytes(32).toString('base64url');
  return {
    token,
    tokenHash: hashToken(token),
    expiresAt: new Date(now.getTime() + sessionTtlMs(env)),
  };
}

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token || '')).digest('hex');
}

function getBearerToken(req) {
  const header = req.get ? req.get('Authorization') : req.headers?.authorization;
  const match = typeof header === 'string' ? /^Bearer ([A-Za-z0-9_-]{32,})$/.exec(header) : null;
  return match ? match[1] : '';
}

function createRequireAuthenticatedUser({ User, isDatabaseReady }) {
  return async (req, res, next) => {
    if (!isDatabaseReady()) {
      return res.status(503).json({ error: 'Authentication is temporarily unavailable.' });
    }

    const token = getBearerToken(req);
    if (!token) return res.status(401).json({ error: 'Authentication required.' });

    try {
      const tokenHash = hashToken(token);
      const now = new Date();
      const user = await User.findOne({
        sessions: { $elemMatch: { tokenHash, expiresAt: { $gt: now } } },
      }).select('_id username sessions.tokenHash sessions.expiresAt');

      if (!user) return res.status(401).json({ error: 'Session is invalid or expired.' });

      const session = user.sessions?.find((entry) => entry.tokenHash === tokenHash && entry.expiresAt > now);
      if (!session) return res.status(401).json({ error: 'Session is invalid or expired.' });
      req.auth = {
        userId: String(user._id),
        username: user.username,
        tokenHash,
        sessionExpiresAt: session.expiresAt,
      };
      return next();
    } catch (error) {
      return next(error);
    }
  };
}

function authenticateThen(requireAuthenticatedUser, req, res, next, onAuthenticated) {
  return requireAuthenticatedUser(req, res, (error) => {
    if (error) return next(error);
    if (!req.auth?.userId) return next(new Error('Authentication did not establish a user.'));
    return onAuthenticated();
  });
}

module.exports = {
  MAX_SESSION_TTL_HOURS,
  PASSWORD_MAX_LENGTH,
  PASSWORD_MIN_LENGTH,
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
};
