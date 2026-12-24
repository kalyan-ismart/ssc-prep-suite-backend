// Record only safe error classifications, never connection strings, prompts,
// tokens, provider keys, or raw database error messages.
function reportAiGuardFailure(stage, error) {
  const name = typeof error?.name === 'string' && /^[A-Za-z]{1,40}$/.test(error.name)
    ? error.name : 'Error';
  const code = Number.isSafeInteger(error?.code) ? String(error.code) : 'unknown';
  const stack = typeof error?.stack === 'string' ? error.stack.split('\n').slice(1).join('\n') : '';
  const location = stack.match(/(?:server|aiUsageLimiter|aiConcurrencyLease)\.js:\d+:\d+/)?.[0] || 'unknown';
  console.error(`[AI_GUARD] ${stage}: ${name}, code ${code}, at ${location}`);
}

module.exports = { reportAiGuardFailure };
