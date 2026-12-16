import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

export function createApiServer() {
  return createServer((request, response) => {
    const pathname = new URL(request.url ?? '/', 'http://localhost').pathname;

    if (pathname !== '/v1/health') {
      response.writeHead(404, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ error: 'not_found' }));
      return;
    }

    if (request.method !== 'GET') {
      response.writeHead(405, {
        allow: 'GET',
        'content-type': 'application/json'
      });
      response.end(JSON.stringify({ error: 'method_not_allowed' }));
      return;
    }

    response.writeHead(200, {
      'cache-control': 'no-store',
      'content-type': 'application/json'
    });
    response.end(JSON.stringify({
      status: 'ok',
      service: 'gods-api-one',
      apiVersion: 'v1'
    }));
  });
}

function start() {
  const port = Number(process.env.PORT ?? 3000);
  const host = process.env.HOST ?? '0.0.0.0';

  if (!Number.isInteger(port) || port < 0 || port > 65535 || host.length === 0) {
    throw new Error('PORT must be an integer from 0 to 65535 and HOST must not be empty');
  }

  const server = createApiServer();
  server.listen(port, host, () => {
    const address = server.address();
    process.stdout.write(`GODS API ONE listening on ${host}:${address.port}\n`);
  });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  start();
}
