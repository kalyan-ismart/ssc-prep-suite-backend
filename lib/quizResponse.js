function cleanJsonResponse(text) {
  const input = String(text).trim();
  const fenced = input.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
  const json = fenced ? fenced[1] : input;
  JSON.parse(json);
  return json;
}

function parseQuizResponse(text) {
  const result = JSON.parse(cleanJsonResponse(text));
  if (!result || !Array.isArray(result.questions) || !result.questions.length || result.questions.length > 10 ||
    result.questions.some((q) => !q || typeof q.question !== 'string' || !q.question.trim() ||
      !Array.isArray(q.options) || q.options.length < 2 || q.options.length > 8 ||
      q.options.some((option) => typeof option !== 'string') || typeof q.answer !== 'string' ||
      !q.options.includes(q.answer) || typeof q.explanation !== 'string')) {
    throw new Error('Invalid quiz response.');
  }
  return { questions: result.questions };
}

module.exports = { cleanJsonResponse, parseQuizResponse };
