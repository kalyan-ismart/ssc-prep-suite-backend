const assert = require('assert');
const http = require('http');
const path = require('path');
const { spawn } = require('child_process');

const backendDir = path.resolve(__dirname, '..');
const port = 43000 + Math.floor(Math.random() * 1000);
let server;
let serverLog = '';

function request(method, route, headers = {}, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      path: route,
      method,
      headers,
    }, (res) => {
      let responseBody = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => { responseBody += chunk; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: responseBody }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

async function waitForServer() {
  let lastError;
  for (let attempt = 0; attempt < 120; attempt += 1) {
    try {
      await request('GET', '/api/health');
      return;
    } catch (error) {
      lastError = error;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
  throw new Error(`Server did not start: ${lastError?.message || 'unknown error'}\n${serverLog}`);
}

async function stopServer() {
  if (!server || server.exitCode !== null) return;
  server.kill('SIGTERM');
  await new Promise((resolve) => {
    const timeout = setTimeout(() => {
      server.kill('SIGKILL');
      resolve();
    }, 2000);
    server.once('exit', () => {
      clearTimeout(timeout);
      resolve();
    });
  });
}

async function run() {
  server = spawn(process.execPath, ['server.js'], {
    cwd: backendDir,
    env: {
      ...process.env,
      PORT: String(port),
      NODE_ENV: 'test',
      ATLAS_URI: 'mongodb://127.0.0.1:1/isolated-test',
      ALLOW_SERVER_GEMINI_KEY: 'false',
      ALLOW_EPHEMERAL_AI_LIMITS_FOR_TESTS: 'true',
      ALLOW_EPHEMERAL_AI_LEASES_FOR_TESTS: 'true',
      ALLOW_EPHEMERAL_AUTH_LIMITS_FOR_TESTS: 'true',
      AI_RATE_LIMIT_PER_MINUTE: '1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  server.stdout.on('data', (chunk) => { serverLog += chunk; });
  server.stderr.on('data', (chunk) => { serverLog += chunk; });

  await waitForServer();

  const health = await request('GET', '/api/health');
  assert.strictEqual(health.status, 200);
  assert.match(health.headers['content-security-policy'], /default-src 'self'/);
  assert.strictEqual(health.headers['x-content-type-options'], 'nosniff');
  assert.strictEqual(health.headers['x-powered-by'], undefined);
  assert.doesNotMatch(health.headers['content-security-policy'], /'unsafe-inline'/);
  assert.match(health.headers['content-security-policy'], /script-src-attr 'none'/);
  assert.match(health.headers['content-security-policy'], /style-src-attr 'none'/);

  const blockedOrigin = await request('OPTIONS', '/users', {
    Origin: 'https://evil.example',
    'Access-Control-Request-Method': 'GET',
  });
  assert.notStrictEqual(blockedOrigin.headers['access-control-allow-origin'], 'https://evil.example');

  const allowedOrigin = await request('OPTIONS', '/users', {
    Origin: 'https://sarkarisuccess.netlify.app',
    'Access-Control-Request-Method': 'GET',
    'Access-Control-Request-Headers': 'Authorization',
  });
  assert.strictEqual(allowedOrigin.status, 204);
  assert.strictEqual(allowedOrigin.headers['access-control-allow-origin'], 'https://sarkarisuccess.netlify.app');
  assert.strictEqual(allowedOrigin.headers['access-control-allow-credentials'], undefined);
  assert.match(allowedOrigin.headers['access-control-allow-headers'], /Authorization/i);
  assert.doesNotMatch(allowedOrigin.headers['access-control-allow-headers'], /X-API-Key/i);

  const studyPreflight = await request('OPTIONS', '/study-state/', {
    Origin: 'https://sarkarisuccess.netlify.app',
    'Access-Control-Request-Method': 'POST',
    'Access-Control-Request-Headers': 'Authorization, Content-Type',
  });
  assert.strictEqual(studyPreflight.status, 204);
  assert.match(studyPreflight.headers['access-control-allow-methods'], /POST/);

  const unprivilegedDataRequest = await request('GET', '/users');
  assert.ok([401, 503].includes(unprivilegedDataRequest.status));

  const unprivilegedModulesRequest = await request('GET', '/modules');
  assert.ok([401, 503].includes(unprivilegedModulesRequest.status));

  const unprivilegedStudyRequest = await request('GET', '/study-state/');
  assert.ok([401, 503].includes(unprivilegedStudyRequest.status));
  const unprivilegedStudyWrite = await request('POST', '/study-state/', { 'Content-Type': 'application/json' }, JSON.stringify({ revision: 0, state: { bookmarks: [] } }));
  assert.ok([401, 503].includes(unprivilegedStudyWrite.status));

  const malformedJson = await request('POST', '/auth/register', {
    'Content-Type': 'application/json',
  }, '{');
  assert.strictEqual(malformedJson.status, 400);
  assert.match(JSON.parse(malformedJson.body).error, /json|request/i);

  const unavailableAi = await request('POST', '/api/flow/generic', {
    'Content-Type': 'application/json',
  }, JSON.stringify({ prompt: 'test' }));
  assert.strictEqual(unavailableAi.status, 503);

  const browserKeyCannotEnableAi = await request('POST', '/api/flow/not-supported', {
    'Content-Type': 'application/json',
    'X-API-Key': 'test-key',
  }, JSON.stringify({}));
  assert.strictEqual(browserKeyCannotEnableAi.status, 503);

  console.log('CORS, data-route, and server-managed AI gateway guards verified.');
}

run()
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(stopServer);
