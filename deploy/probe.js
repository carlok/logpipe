// Run inside the analyst: the only way out must be the gateway, and only to the configured model server.
const net = require('net');

const attempt = (host, port, request) =>
  new Promise((resolve) => {
    const socket = net.connect({ host, port });
    const done = (result) => {
      socket.destroy();
      resolve(result);
    };
    socket.setTimeout(8000, () => done('timeout'));
    socket.on('error', (error) => done(error.code));
    socket.on('connect', () => (request ? socket.write(request) : done('connected')));
    socket.on('data', (data) => done(data.toString().split('\r\n')[0]));
  });

const tunnel = (host, port = 443) =>
  attempt('gateway', 8888, `CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n\r\n`);

const model = new URL(process.env.LOGPIPE_BACKEND === 'openai' ? process.env.LOGPIPE_URL : 'https://api.anthropic.com');
const port = Number(model.port) || (model.protocol === 'http:' ? 80 : 443);
const other = model.hostname === 'api.anthropic.com' ? 'example.com' : 'api.anthropic.com';

(async () => {
  const checks = [
    ['the model server through the gateway', await tunnel(model.hostname, port), /^HTTP\/1\.\d 200/],
    ['another host through the gateway', await tunnel(other, port), /^HTTP\/1\.\d 403/],
    ['a look-alike host', await tunnel(`${model.hostname}.example.com`, port), /^HTTP\/1\.\d 403/],
    ['another port of the model server', await tunnel(model.hostname, 22), /^HTTP\/1\.\d 403/],
    ['a direct connection', await attempt('1.1.1.1', 443), /^(ENETUNREACH|EHOSTUNREACH|ECONNREFUSED|timeout)$/],
  ];
  for (const [what, got, wanted] of checks) {
    const good = wanted.test(got);
    console.log(`  ${good ? 'as expected' : 'WRONG'}: ${what} -> ${got}`);
    if (!good) process.exitCode = 1;
  }
})();
