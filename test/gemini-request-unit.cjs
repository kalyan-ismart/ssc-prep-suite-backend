const assert = require('assert');
const { LIST_MODELS_URL, modelUrl, providerHeaders, sendSafeAiError, isUnsupportedSearchError } = require('../lib/geminiRequest');
const dummyKey = 'dummy-secret-for-test';
assert.ok(!LIST_MODELS_URL.includes(dummyKey));
assert.ok(!modelUrl('model/test').includes(dummyKey));
assert.match(modelUrl('model/test'), /model%2Ftest:generateContent$/);
assert.strictEqual(providerHeaders(dummyKey, true)['x-goog-api-key'], dummyKey);
assert.strictEqual(providerHeaders(dummyKey, true)['Content-Type'], 'application/json');
assert.ok(isUnsupportedSearchError(400, 'Google Search tool is not supported for this model'));
assert.ok(!isUnsupportedSearchError(429, 'Google Search quota exceeded'));
assert.ok(!isUnsupportedSearchError(503, 'Tool is temporarily unavailable'));
assert.ok(!isUnsupportedSearchError(400, 'Invalid unrelated prompt'));
let result;
const res = { status(value) { result = { status: value }; return this; }, json(body) { result.body = body; } };
const original = console.error;
let diagnostic = '';
try {
  console.error = (message) => { diagnostic += `${message}\n`; };
  sendSafeAiError(res, Object.assign(new Error(`provider error containing ${dummyKey}`), { status: 400 }));
} finally { console.error = original; }
assert.strictEqual(result.status, 503);
assert.ok(!JSON.stringify(result).includes(dummyKey));
assert.ok(!diagnostic.includes(dummyKey));
assert.match(diagnostic, /\[AI_PROVIDER\] status=400/);
sendSafeAiError(res, Object.assign(new Error('Input is too long.'), { status: 413, expose: true }));
assert.deepStrictEqual(result, { status: 413, body: { error: 'Input is too long.' } });
console.log('Gemini credentials stay in headers and provider errors are redacted.');
