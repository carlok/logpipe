// Run inside the analyst: the only way out must be the gateway, and only to the model API.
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

const tunnel = (host) =>
  attempt('gateway', 8888, `CONNECT ${host}:443 HTTP/1.1\r\nHost: ${host}:443\r\n\r\n`);

(async () => {
  const checks = [
    ['the model API through the gateway', await tunnel('api.anthropic.com'), /^HTTP\/1\.\d 200/],
    ['another host through the gateway', await tunnel('example.com'), /^HTTP\/1\.\d 403/],
    ['a look-alike host', await tunnel('api.anthropic.com.example.com'), /^HTTP\/1\.\d 403/],
    ['a direct connection', await attempt('1.1.1.1', 443), /^(ENETUNREACH|EHOSTUNREACH|ECONNREFUSED|timeout)$/],
  ];
  for (const [what, got, wanted] of checks) {
    const good = wanted.test(got);
    console.log(`  ${good ? 'as expected' : 'WRONG'}: ${what} -> ${got}`);
    if (!good) process.exitCode = 1;
  }
})();
