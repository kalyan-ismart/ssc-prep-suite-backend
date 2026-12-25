const { reportAiGuardFailure } = require('./aiGuardDiagnostics');

const LIST_MODELS_URL = 'https://generativelanguage.googleapis.com/v1beta/models';
function modelUrl(model) {
  return `${LIST_MODELS_URL}/${encodeURIComponent(model)}:generateContent`;
}
function providerHeaders(apiKey, json = false) {
  return { 'x-goog-api-key': apiKey, ...(json ? { 'Content-Type': 'application/json' } : {}) };
}
function isUnsupportedSearchError(status, message) {
  return [400, 422].includes(status) && typeof message === 'string' &&
    /google.?search|grounding|tool/i.test(message) && /unsupported|not supported|not available|unknown|unrecognized|invalid/i.test(message);
}
function chatSearchEnabled(body) {
  // Preserve existing clients; the current study-chat interface opts out.
  return body?.enableSearch !== false;
}
function sendSafeAiError(res, error) {
  if (res.headersSent || res.destroyed) return;
  if (error?.expose === true && [400, 413].includes(error.status)) {
    return res.status(error.status).json({ error: error.message });
  }
  reportAiGuardFailure('provider', error);
  // Record only a numeric upstream status; provider messages may contain secrets.
  const upstreamStatus = Number.isInteger(error?.status) && error.status >= 400 && error.status <= 599
    ? error.status : 'unknown';
  console.error(`[AI_PROVIDER] status=${upstreamStatus}`);
  const status = error?.status === 429 ? 429 : error?.status === 408 ? 504 : 503;
  return res.status(status).json({ error: status === 429 ? 'AI service is busy. Please try again later.' : 'AI service is temporarily unavailable.' });
}
module.exports = { LIST_MODELS_URL, modelUrl, providerHeaders, sendSafeAiError, isUnsupportedSearchError, chatSearchEnabled };
