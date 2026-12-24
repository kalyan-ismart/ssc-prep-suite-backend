function getServerGeminiApiKey(env = process.env) {
  // Explicit opt-in prevents a configured provider credential from becoming an
  // anonymous public proxy by accident.
  if (env.ALLOW_SERVER_GEMINI_KEY !== 'true') return '';

  for (const name of ['GEMINI_API_KEY', 'API_KEY']) {
    const value = env[name];
    if (typeof value === 'string' && value.trim()) return value.trim();
  }
  return '';
}

module.exports = { getServerGeminiApiKey };
