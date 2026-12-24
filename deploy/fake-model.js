// For deploy/test.sh: a server with OpenAI's chat API that reports the first pattern it is shown.
const http = require('http');

http.createServer((request, response) => {
  let body = '';
  request.on('data', (part) => (body += part));
  request.on('end', () => {
    const asked = JSON.parse(body);
    const prompt = asked.messages[1].content;
    const text = 'from the fake model';
    const finding = {
      title: request.headers.authorization === 'Bearer key-for-the-test' ? 'FAKE with key' : 'FAKE without key',
      severity: 'low', evidence: [/"id":"(P\d+)"/.exec(prompt)[1]], seen: text, likely_cause: text,
      remedy_type: 'investigate', remedy: text, how_to_test: text,
    };
    const content = JSON.stringify({ findings: [finding], notes: '' });
    response.setHeader('Content-Type', 'application/json');
    response.end(JSON.stringify({
      choices: [{ message: { role: 'assistant', content }, finish_reason: 'stop' }],
      usage: { prompt_tokens: Math.round(prompt.length / 3), completion_tokens: 50 },
    }));
  });
}).listen(8080);
