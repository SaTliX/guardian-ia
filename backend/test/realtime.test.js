const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const jwt = require('jsonwebtoken');
const { io: connect } = require('socket.io-client');
const { attachRealtime } = require('../src/realtime');
const { loadConfig } = require('../src/config');

const SECRET = require('crypto').randomBytes(32).toString('hex');
const config = loadConfig({ JWT_SECRET: SECRET, NODE_ENV: 'test' });

let server;
let io;
let url;

before(async () => {
  server = http.createServer();
  io = attachRealtime(server, config);
  server.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  url = `http://127.0.0.1:${server.address().port}`;
});

after(() => {
  io.close();
  server.close();
});

function tryConnect(auth) {
  return new Promise((resolve) => {
    const socket = connect(url, { auth, transports: ['websocket'], reconnection: false });
    socket.on('connect', () => { socket.close(); resolve('connected'); });
    socket.on('connect_error', (err) => { socket.close(); resolve(err.message); });
  });
}

test('WebSocket refuses clients without a valid token', async () => {
  assert.equal(await tryConnect({}), 'unauthorized');
  assert.equal(await tryConnect({ token: 'garbage' }), 'unauthorized');
});

test('WebSocket accepts a valid tenant token', async () => {
  const token = jwt.sign({ client_id: 'a', agentIds: ['001'] }, SECRET, { algorithm: 'HS256', issuer: 'guardian-ia' });
  assert.equal(await tryConnect({ token }), 'connected');
});
