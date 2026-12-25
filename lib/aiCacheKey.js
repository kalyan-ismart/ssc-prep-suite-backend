// Include the authenticated account in the key to isolate cached AI output.
function aiCacheKey(userId, type, body) {
  if (!userId) throw new Error('An authenticated user is required for AI caching.');
  return JSON.stringify([String(userId), type, body]);
}

module.exports = { aiCacheKey };
