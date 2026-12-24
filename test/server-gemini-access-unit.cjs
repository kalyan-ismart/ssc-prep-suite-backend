const assert = require('assert');
const { getServerGeminiApiKey } = require('../lib/serverGeminiAccess');

assert.strictEqual(getServerGeminiApiKey({}), '');
assert.strictEqual(getServerGeminiApiKey({ GEMINI_API_KEY: 'provider-key' }), '');
assert.strictEqual(getServerGeminiApiKey({ ALLOW_SERVER_GEMINI_KEY: 'false', GEMINI_API_KEY: 'provider-key' }), '');
assert.strictEqual(getServerGeminiApiKey({ ALLOW_SERVER_GEMINI_KEY: 'true' }), '');
assert.strictEqual(getServerGeminiApiKey({ ALLOW_SERVER_GEMINI_KEY: 'true', GEMINI_API_KEY: '  provider-key  ' }), 'provider-key');
assert.strictEqual(getServerGeminiApiKey({ ALLOW_SERVER_GEMINI_KEY: 'true', API_KEY: 'fallback-key' }), 'fallback-key');

console.log('Server-owned Gemini credential opt-in verified.');
