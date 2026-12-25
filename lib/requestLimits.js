const { createAiUsageLimiter, positiveInteger } = require('./aiUsageLimiter');

function makeLimiter({ Model, isDatabaseReady, env, limit, windowMs, testFallback }) {
  return createAiUsageLimiter({ RateLimitModel: Model, isDatabaseReady, env: {
    NODE_ENV: env.NODE_ENV,
    ALLOW_EPHEMERAL_AI_LIMITS_FOR_TESTS: env.NODE_ENV === 'test' && testFallback === 'true' ? 'true' : 'false',
    AI_RATE_LIMIT_PER_MINUTE: String(limit), AI_RATE_LIMIT_WINDOW_MS: String(windowMs),
  } });
}

function createRequestLimits({ Model, isDatabaseReady, env = process.env }) {
  const testFallback = env.ALLOW_EPHEMERAL_AUTH_LIMITS_FOR_TESTS;
  const authIp = makeLimiter({ Model, isDatabaseReady, env, testFallback,
    limit: positiveInteger(env.AUTH_IP_LIMIT_PER_MINUTE, 100, 1, 100000), windowMs: 60000 });
  const authAccount = makeLimiter({ Model, isDatabaseReady, env, testFallback,
    limit: positiveInteger(env.AUTH_ACCOUNT_LIMIT_PER_WINDOW, 30, 1, 10000),
    windowMs: positiveInteger(env.AUTH_ACCOUNT_WINDOW_MS, 15 * 60000, 1000, 60 * 60000) });
  const aiUser = makeLimiter({ Model, isDatabaseReady, env, testFallback: env.ALLOW_EPHEMERAL_AI_LIMITS_FOR_TESTS,
    limit: positiveInteger(env.AI_RATE_LIMIT_PER_MINUTE, 12, 1, 1000),
    windowMs: positiveInteger(env.AI_RATE_LIMIT_WINDOW_MS, 60000, 1000, 60 * 60000) });
  const aiIp = makeLimiter({ Model, isDatabaseReady, env, testFallback: env.ALLOW_EPHEMERAL_AI_LIMITS_FOR_TESTS,
    limit: positiveInteger(env.AI_IP_LIMIT_PER_MINUTE, 600, 1, 100000),
    windowMs: positiveInteger(env.AI_RATE_LIMIT_WINDOW_MS, 60000, 1000, 60 * 60000) });

  async function consumeAi({ ip, userId }) {
    const ipResult = await aiIp.consume({ ip, apiKey: 'scope:ai-ip' });
    if (!ipResult.allowed) return ipResult;
    return aiUser.consume({ ip: 'all', apiKey: `scope:ai-user:${userId}` });
  }
  async function consumeAuthIp(ip) { return authIp.consume({ ip, apiKey: 'scope:auth-ip' }); }
  async function consumeAuthAccount(username) {
    return authAccount.consume({ ip: 'all', apiKey: `scope:auth-user:${String(username).trim().toLowerCase()}` });
  }
  return { consumeAi, consumeAuthIp, consumeAuthAccount };
}

function getTrustedProxyHops(env = process.env) {
  const value = env.TRUST_PROXY_HOPS;
  if (value == null || value === '') return 0;
  if (!/^[0-5]$/.test(value)) throw new Error('TRUST_PROXY_HOPS must be an integer from 0 to 5.');
  return Number(value);
}

function isAuthAttempt(req) {
  const path = req.path.toLowerCase().replace(/\/+$/, '');
  return req.method === 'POST' && (path === '/login' || path === '/register');
}

function limitAuth(limits, phase) {
  return async (req, res, next) => {
    if (!isAuthAttempt(req)) return next();
    if (phase === 'account' && (typeof req.body?.username !== 'string' || !req.body.username.trim())) return next();
    try {
      const result = phase === 'ip'
        ? await limits.consumeAuthIp(req.ip || req.socket?.remoteAddress || 'unknown')
        : await limits.consumeAuthAccount(req.body.username.slice(0, 256));
      if (!result.allowed) {
        res.set('Retry-After', String(result.retryAfter));
        return res.status(429).json({ error: 'Too many account attempts. Please wait before trying again.' });
      }
      return next();
    } catch (_) { return res.status(503).json({ error: 'Account access is temporarily unavailable.' }); }
  };
}

module.exports = { createRequestLimits, getTrustedProxyHops, isAuthAttempt, limitAuth };
