const assert = require('assert');
const { applyEnvContents } = require('../lib/envFile');
const environment = { PRESENT: 'platform-value', EMPTY: '' };
applyEnvContents('PRESENT=local-value\nEMPTY=local-value\nFIRST="example=value"\n# ignored\nINVALID KEY=skip', environment);
applyEnvContents('FIRST=other-file\nSECOND=next', environment);
assert.deepStrictEqual(environment, { PRESENT: 'platform-value', EMPTY: '', FIRST: 'example=value', SECOND: 'next' });
console.log('Runtime environment takes precedence over local env files.');
