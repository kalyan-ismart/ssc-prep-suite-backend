// Record only safe error classifications, never connection strings, prompts,
// tokens, provider keys, or raw database error messages.
function reportAiGuardFailure(stage, error) {
  const name = typeof error?.name === 'string' && /^[A-Za-z]{1,40}$/.test(error.name)
    ? error.name : 'Error';
  const code = Number.isSafeInteger(error?.code) ? String(error.code) : 'unknown';
  console.error(`[AI_GUARD] ${stage}: ${name}, code ${code}`);
}

module.exports = { reportAiGuardFailure };
