const assert = require('assert');
const { aiCacheKey } = require('../lib/aiCacheKey');
const body = { prompt: 'same prompt', bypassCache: false };
assert.notStrictEqual(aiCacheKey('account-a', 'generic', body), aiCacheKey('account-b', 'generic', body));
assert.strictEqual(aiCacheKey('account-a', 'generic', body), aiCacheKey('account-a', 'generic', body));
assert.throws(() => aiCacheKey('', 'generic', body));
console.log('AI cache is scoped to the authenticated account.');
