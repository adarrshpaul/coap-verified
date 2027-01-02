import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { createServer as createTcpServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { CoapApp, SecureApp, memoryStore } from '../dist/index.js';
import { connect, RequestError } from '../dist/client.js';
import { Handle } from '../dist/values.js';

function wsAccept(key) {
  return createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
}

function encodeWsFrame(opcode, payload, fin = true) {
  const data = typeof payload === 'string' ? Buffer.from(payload) : Buffer.from(payload);
  const first = (fin ? 0x80 : 0x00) | (opcode & 0x0f);
  if (data.length < 126) return Buffer.concat([Buffer.from([first, data.length]), data]);
  if (data.length < 65536) {
    const h = Buffer.alloc(4);
    h[0] = first;
    h[1] = 126;
    h.writeUInt16BE(data.length, 2);
    return Buffer.concat([h, data]);
  }
  const h = Buffer.alloc(10);
  h[0] = first;
  h[1] = 127;
  h.writeBigUInt64BE(BigInt(data.length), 2);
  return Buffer.concat([h, data]);
}

function parseWsFrames(buf) {
  const frames = [];
  let offset = 0;
  while (offset + 2 <= buf.length) {
    const opcode = buf[offset] & 0x0f;
    const masked = (buf[offset + 1] & 0x80) !== 0;
    let len = buf[offset + 1] & 0x7f;
    let pos = offset + 2;
    if (len === 126) {
      if (pos + 2 > buf.length) break;
      len = buf.readUInt16BE(pos);
      pos += 2;
    } else if (len === 127) {
      if (pos + 8 > buf.length) break;
      len = Number(buf.readBigUInt64BE(pos));
      pos += 8;
    }
    const maskLen = masked ? 4 : 0;
    if (pos + maskLen + len > buf.length) break;
    let payload = buf.subarray(pos + maskLen, pos + maskLen + len);
    if (masked) {
      const mask = buf.subarray(pos, pos + 4);
      const out = Buffer.allocUnsafe(len);
      for (let i = 0; i < len; i++) out[i] = payload[i] ^ mask[i & 3];
      payload = out;
    }
    frames.push({ opcode, payload });
    offset = pos + maskLen + len;
  }
  return { frames, rest: buf.subarray(offset) };
}

async function startWsHarness(onClient) {
  const sockets = new Set();
  const server = createServer((_req, res) => {
    res.writeHead(404);
    res.end();
  });
  server.on('upgrade', (req, socket, head) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    onClient(req, socket, head);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    port,
    sockets,
    close: () => {
      for (const s of sockets) s.destroy();
      server.closeAllConnections?.();
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

function acceptUpgrade(req, socket, subprotocol = 'coap') {
  const headers = [
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${wsAccept(req.headers['sec-websocket-key'])}`,
  ];
  if (subprotocol) headers.push(`Sec-WebSocket-Protocol: ${subprotocol}`);
  socket.write(`${headers.join('\r\n')}\r\n\r\n`);
}

function attachRawReader(socket, onFrame, head = Buffer.alloc(0)) {
  let buf = Buffer.from(head);
  const feed = (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    const parsed = parseWsFrames(buf);
    buf = parsed.rest;
    for (const f of parsed.frames) onFrame(f);
  };
  if (buf.length) feed(Buffer.alloc(0));
  socket.on('data', feed);
}

test('connect validates scheme and tls/dtls combinations for WebSocket URIs', async () => {
  await assert.rejects(connect('ftp://127.0.0.1'), TypeError);
  await assert.rejects(connect('coap+ws://127.0.0.1', { tls: { ca: 'x' } }), TypeError);
  await assert.rejects(connect('coap+ws://127.0.0.1', { dtls: { ca: 'x' } }), TypeError);
  await assert.rejects(connect('coaps+ws://127.0.0.1', { dtls: { ca: 'x' } }), TypeError);
  await assert.rejects(connect('coap://127.0.0.1', { tls: { ca: 'x' } }), TypeError);
  await assert.rejects(connect('coaps://127.0.0.1', { dtls: { ca: 'x' }, tls: { ca: 'x' } }), TypeError);
  await assert.rejects(connect('coap+ws://127.0.0.1/extra'), TypeError);
});

test('WebSocket handshake requires the coap subprotocol', async () => {
  let sentProto = null;
  const harness = await startWsHarness((req, socket) => acceptUpgrade(req, socket, sentProto));
  try {
    await assert.rejects(
      connect(`coap+ws://127.0.0.1:${harness.port}`),
      (err) => err instanceof RequestError && err.reason === 'handshake',
    );
    sentProto = 'chat';
    await assert.rejects(
      connect(`coap+ws://127.0.0.1:${harness.port}`),
      (err) => err instanceof RequestError && err.reason === 'handshake',
    );
  } finally {
    await harness.close();
  }
});

test('WebSocket attack: wrong length field, before CSM, oversized, text frame, close mid-request', async () => {
  let mode = '';
  const capturedAborts = [];
  const harness = await startWsHarness((req, socket, head) => {
    acceptUpgrade(req, socket, 'coap');
    const conn = new Handle('connection.ws', null);
    let freed = false;
    const freeConn = () => {
      if (!freed) {
        freed = true;
        conn.free();
      }
    };
    const sendCsm = () => {
      const s = conn.call('poll');
      for (const f of s.send) socket.write(encodeWsFrame(0x02, f));
    };
    if (mode !== 'before-csm') sendCsm();
    attachRawReader(
      socket,
      ({ opcode, payload }) => {
        if (opcode === 0x08) {
          freeConn();
          socket.end();
          return;
        }
        if (opcode !== 0x02 || freed) return;
        const step = conn.call('receive', payload);
        for (const ev of step.events) {
          if (ev.kind === 'closed') capturedAborts.push(ev.reason);
          if (ev.kind !== 'request') continue;
          if (mode === 'wrong-len') {
            socket.write(encodeWsFrame(0x02, Uint8Array.of(0x10, 0x01)));
          } else if (mode === 'before-csm') {
            socket.write(encodeWsFrame(0x02, Uint8Array.of(0x00, 0x45)));
          } else if (mode === 'oversize') {
            socket.write(encodeWsFrame(0x02, new Uint8Array(8500)));
          } else if (mode === 'text-frame') {
            socket.write(encodeWsFrame(0x01, 'not binary'));
          } else if (mode === 'close-mid') {
            socket.write(encodeWsFrame(0x08, Buffer.alloc(0)));
            socket.end();
          }
        }
      },
      head,
    );
    socket.on('close', freeConn);
  });

  try {
    for (const [m, expected] of [
      ['wrong-len', 'invalid'],
      ['before-csm', 'invalid'],
      ['oversize', 'invalid'],
      ['text-frame', 'invalid'],
      ['close-mid', 'closed'],
    ]) {
      mode = m;
      const client = await connect(`coap+ws://127.0.0.1:${harness.port}`);
      try {
        await assert.rejects(
          client.get('/test'),
          (err) => err instanceof RequestError && err.reason === expected,
          `mode ${m} expected ${expected}`,
        );
      } finally {
        client.close();
      }
    }
    assert.ok(capturedAborts.includes('text frame'), `expected aborted reason 'text frame', got ${capturedAborts}`);
  } finally {
    await harness.close();
  }
});

test('WebSocket client supports OSCORE, large responses, and Observe', async () => {
  const masterSecret = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
  const clientId = Uint8Array.of(0x01);
  const serverId = Uint8Array.of(0x53);
  const app = new CoapApp();
  let state = 'alpha';
  const big = new Uint8Array(5000).fill(0x5a);
  app.get('/state', () => state, { obs: true });
  app.get('/big', () => big);
  app.put('/echo', (r) => r.payload);
  const secure = new SecureApp(app, {
    keys: (kid) => (Buffer.from(kid).equals(Buffer.from(clientId)) ? { name: 'c1', masterSecret } : undefined),
    store: memoryStore(),
    serverId,
  });

  const fakeSender = { address: '127.0.0.1', port: 1 };
  const conns = new Set();
  const tickets = [];
  const harness = await startWsHarness((req, socket, head) => {
    acceptUpgrade(req, socket, 'coap');
    const conn = new Handle('connection.ws', { recognize: [9], max_observers: 8 });
    conns.add(conn);
    const flush = (s) => {
      for (const f of s.send) socket.write(encodeWsFrame(0x02, f));
      for (const ev of s.events) {
        if (ev.kind === 'request') {
          const ticket = ev.id;
          const req = ev.request;
          secure.dispatch(req, undefined, true, undefined, fakeSender).then((res) => {
            if (!conns.has(conn)) return;
            const [cls, det] = res.code.split('.').map(Number);
            flush(conn.call('respond', ticket, { code: (cls << 5) | det, options: res.options, payload: res.payload }));
            if (req.options.some(([n]) => n === 6)) tickets.push({ conn, ticket, req });
          });
        }
      }
    };
    flush(conn.call('poll'));
    attachRawReader(
      socket,
      ({ opcode, payload }) => {
        if (opcode === 0x08) {
          conns.delete(conn);
          conn.free();
          socket.end();
          return;
        }
        if (opcode === 0x02 && conns.has(conn)) flush(conn.call('receive', payload));
      },
      head,
    );
    socket.on('close', () => {
      if (conns.delete(conn)) conn.free();
    });
  });

  try {
    let next = 0;
    const client = await connect(`coap+ws://127.0.0.1:${harness.port}`, {
      keys: {
        masterSecret,
        clientId,
        serverId,
        numbers: { load: () => next, save: (n) => void (next = n) },
      },
    });
    try {
      const r1 = await client.get('/state');
      assert.equal(r1.text(), 'alpha');
      const r2 = await client.put('/echo', Uint8Array.from({ length: 4000 }, (_, i) => i & 255));
      assert.equal(r2.payload.length, 4000);
      assert.equal(r2.payload[3999], 3999 & 255);
      const r3 = await client.get('/big');
      assert.deepEqual(r3.payload, big);

      const seen = [];
      for await (const { response } of client.observe('/state')) {
        seen.push(response.text());
        if (seen.length === 1) {
          state = 'beta';
          const obs = tickets[0];
          const res = await secure.changed({ raw: obs.req, from: fakeSender }, ['state']);
          const [cls, det] = res.code.split('.').map(Number);
          const step = obs.conn.call('notify', obs.ticket, {
            code: (cls << 5) | det,
            options: res.options,
            payload: res.payload,
          });
          for (const s of [...harness.sockets]) {
            for (const f of step.send) s.write(encodeWsFrame(0x02, f));
          }
        } else {
          break;
        }
      }
      assert.deepEqual(seen, ['alpha', 'beta']);
    } finally {
      client.close();
    }
  } finally {
    await harness.close();
  }
});

test('WebSocket delivers 2.05 response and last observe notification when followed immediately by Release', async () => {
  const csmFrame = encodeWsFrame(0x02, Uint8Array.of(0x00, 0xe1));
  const releaseFrame = encodeWsFrame(0x02, Uint8Array.of(0x00, 0xe4));
  let mode = 'get';
  const harness = await startWsHarness((req, socket, head) => {
    acceptUpgrade(req, socket, 'coap');
    const conn = new Handle('connection.ws', { max_observers: 4 });
    let freed = false;
    const freeConn = () => {
      if (!freed) {
        freed = true;
        conn.free();
      }
    };
    socket.write(csmFrame);
    attachRawReader(
      socket,
      ({ opcode, payload }) => {
        if (opcode === 0x08 || freed) {
          freeConn();
          socket.end();
          return;
        }
        if (opcode !== 0x02) return;
        const step = conn.call('receive', payload);
        for (const ev of step.events) {
          if (ev.kind !== 'request') continue;
          if (mode === 'get') {
            const s = conn.call('respond', ev.id, {
              code: 0x45,
              options: [],
              payload: Buffer.from('ok'),
            });
            // Write response 2.05 and RELEASE 7.04 in one TCP write.
            socket.write(Buffer.concat([encodeWsFrame(0x02, s.send[0]), releaseFrame]));
          } else {
            const s1 = conn.call('respond', ev.id, {
              code: 0x45,
              options: [[6, Uint8Array.of()]],
              payload: Buffer.from('first'),
            });
            socket.write(encodeWsFrame(0x02, s1.send[0]));
            setTimeout(() => {
              if (freed) return;
              const s2 = conn.call('notify', ev.id, {
                code: 0x45,
                options: [],
                payload: Buffer.from('last'),
              });
              socket.write(Buffer.concat([encodeWsFrame(0x02, s2.send[0]), releaseFrame]));
            }, 30);
          }
        }
      },
      head,
    );
    socket.on('close', freeConn);
  });

  try {
    mode = 'get';
    const c1 = await connect(`coap+ws://127.0.0.1:${harness.port}`);
    try {
      const r = await c1.get('/x');
      assert.equal(r.code, '2.05');
      assert.equal(r.text(), 'ok');
    } finally {
      c1.close();
    }

    mode = 'observe';
    const c2 = await connect(`coap+ws://127.0.0.1:${harness.port}`);
    const seen = [];
    try {
      await assert.rejects(
        async () => {
          for await (const { response } of c2.observe('/obs')) seen.push(response.text());
        },
        (err) => err instanceof RequestError && err.reason === 'closed',
      );
      assert.deepEqual(seen, ['first', 'last']);
    } finally {
      c2.close();
    }
  } finally {
    await harness.close();
  }
});

test('WebSocket times out silent requests, dead observations, and mute HTTP upgrades', async () => {
  const silentHarness = await startWsHarness((req, socket, head) => {
    acceptUpgrade(req, socket, 'coap');
    const conn = new Handle('connection.ws', { max_observers: 4 });
    let freed = false;
    const freeConn = () => {
      if (!freed) {
        freed = true;
        conn.free();
      }
    };
    for (const f of conn.call('poll').send) socket.write(encodeWsFrame(0x02, f));
    attachRawReader(
      socket,
      ({ opcode, payload }) => {
        if (opcode === 0x08 || freed) {
          freeConn();
          socket.end();
          return;
        }
        if (opcode !== 0x02) return;
        const step = conn.call('receive', payload);
        for (const ev of step.events) {
          if (ev.kind === 'request' && ev.request.options.some(([n]) => n === 6)) {
            const s1 = conn.call('respond', ev.id, {
              code: 0x45,
              options: [[6, Uint8Array.of()]],
              payload: Buffer.from('v1'),
            });
            for (const f of s1.send) socket.write(encodeWsFrame(0x02, f));
          }
        }
        // Ignore GET /silent and ignore all subsequent Pings cleanly.
      },
      head,
    );
    socket.on('close', freeConn);
  });

  const muteSockets = new Set();
  const muteServer = createTcpServer((s) => {
    muteSockets.add(s);
    s.on('close', () => muteSockets.delete(s));
  });
  muteServer.unref();
  await new Promise((resolve) => muteServer.listen(0, '127.0.0.1', resolve));
  const mutePort = muteServer.address().port;

  const limit = (p, label) =>
    Promise.race([
      p,
      new Promise((_, reject) => setTimeout(() => reject(new Error(`${label} timed out at 12s`)), 12_000)),
    ]);

  try {
    const quick = { timeout: 1_000 };
    const cSilentGet = await connect(`coap+ws://127.0.0.1:${silentHarness.port}`, quick);
    const cSilentObs = await connect(`coap+ws://127.0.0.1:${silentHarness.port}`, quick);
    try {
      await Promise.all([
        limit(
          assert.rejects(
            cSilentGet.get('/silent'),
            (err) => err instanceof RequestError && err.reason === 'timeout',
          ),
          'silent get',
        ),
        limit(
          (async () => {
            const seen = [];
            await assert.rejects(
              async () => {
                for await (const { response } of cSilentObs.observe('/obs')) seen.push(response.text());
              },
              (err) => err instanceof RequestError && err.reason === 'timeout',
            );
            assert.deepEqual(seen, ['v1']);
          })(),
          'silent obs',
        ),
        limit(
          assert.rejects(
            connect(`coap+ws://127.0.0.1:${mutePort}`, quick),
            (err) => err instanceof RequestError && err.reason === 'handshake',
          ),
          'mute_http ws',
        ),
        limit(
          assert.rejects(
            connect(`coaps+ws://127.0.0.1:${mutePort}`, { ...quick, tls: { ca: 'unused' } }),
            (err) => err instanceof RequestError && err.reason === 'handshake',
          ),
          'mute_http wss',
        ),
      ]);
    } finally {
      cSilentGet.close();
      cSilentObs.close();
    }
  } finally {
    for (const s of muteSockets) s.destroy();
    await Promise.all([silentHarness.close(), new Promise((resolve) => muteServer.close(resolve))]);
  }
});

test('WebSocket: a busy connection does not keep a silent request alive', async () => {
  // Answers /x and each Ping, and never answers /silent.
  const harness = await startWsHarness((req, socket, head) => {
    acceptUpgrade(req, socket, 'coap');
    const conn = new Handle('connection.ws', null);
    let freed = false;
    const write = (frames) => frames.forEach((f) => socket.write(encodeWsFrame(0x02, f)));
    write(conn.call('poll').send);
    attachRawReader(
      socket,
      ({ opcode, payload }) => {
        if (opcode === 0x08 || freed) {
          if (!freed) conn.free();
          freed = true;
          socket.end();
          return;
        }
        if (opcode !== 0x02) return;
        const step = conn.call('receive', payload);
        write(step.send);
        for (const ev of step.events) {
          if (ev.kind !== 'request' || ev.request.path[0] !== 'x') continue;
          write(conn.call('respond', ev.id, { code: 0x45, options: [], payload: Buffer.from('ok') }).send);
        }
      },
      head,
    );
  });
  const client = await connect(`coap+ws://127.0.0.1:${harness.port}`, { timeout: 800 });
  try {
    let outcome;
    const started = Date.now();
    const silent = client.get('/silent').then(
      () => (outcome = 'answered'),
      (err) => (outcome = err.reason),
    );
    // Without a limit of its own, each of these requests would restart the time of the silent one.
    while (!outcome && Date.now() - started < 3_000) {
      assert.equal((await client.get('/x')).text(), 'ok');
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    assert.equal(outcome, 'timeout');
    await silent;
  } finally {
    client.close();
    await harness.close();
  }
});

test('WebSocket: a slow transfer in blocks gets more time with each block', async () => {
  const body = Buffer.alloc(40_000, 7);
  const harness = await startWsHarness((req, socket, head) => {
    acceptUpgrade(req, socket, 'coap');
    const conn = new Handle('connection.ws', null);
    let freed = false;
    const write = (frame) => socket.writable && socket.write(encodeWsFrame(0x02, frame));
    // A response takes 300 ms. A Pong does not wait.
    const send = (frames) => frames.forEach((f) => (f[1] === 0x45 ? setTimeout(write, 300, f) : write(f)));
    send(conn.call('poll').send);
    attachRawReader(
      socket,
      ({ opcode, payload }) => {
        if (opcode === 0x08 || freed) {
          if (!freed) conn.free();
          freed = true;
          socket.end();
          return;
        }
        if (opcode !== 0x02) return;
        const step = conn.call('receive', payload);
        send(step.send);
        for (const ev of step.events) {
          if (ev.kind !== 'request') continue;
          send(conn.call('respond', ev.id, { code: 0x45, options: [], payload: body }).send);
        }
      },
      head,
    );
  });
  const client = await connect(`coap+ws://127.0.0.1:${harness.port}`, { timeout: 800 });
  try {
    const started = Date.now();
    assert.equal((await client.get('/big')).payload.length, body.length);
    assert.ok(Date.now() - started > 800, 'the transfer was longer than the time for one answer');
  } finally {
    client.close();
    await harness.close();
  }
});

test('WebSocket: a wrong message that arrives together with "open" does not break connect', async () => {
  const original = globalThis.WebSocket;
  globalThis.WebSocket = class extends EventTarget {
    static OPEN = 1;
    static CONNECTING = 0;
    readyState = 0;
    protocol = 'coap';
    constructor() {
      super();
      setTimeout(() => {
        this.readyState = 1;
        this.dispatchEvent(new Event('open'));
        this.dispatchEvent(new MessageEvent('message', { data: 'text' }));
      });
    }
    send() {}
    close() {
      this.readyState = 3;
    }
  };
  try {
    const client = await connect('coap+ws://127.0.0.1:1');
    await assert.rejects(client.get('/x'), RequestError);
  } finally {
    globalThis.WebSocket = original;
  }
});

test('timeout is an option of WebSocket connections only', async () => {
  await assert.rejects(connect('coap://127.0.0.1', { timeout: 5 }), TypeError);
  await assert.rejects(connect('coap+ws://127.0.0.1', { timeout: 0 }), TypeError);
});

test('WebSocket requires globalThis.WebSocket (Node >= 22)', async () => {
  const origWs = globalThis.WebSocket;
  delete globalThis.WebSocket;
  try {
    for (const uri of ['coap+ws://127.0.0.1:1', 'coaps+ws://127.0.0.1:1']) {
      await assert.rejects(
        connect(uri),
        (err) => err instanceof TypeError && err.message.includes('Node >= 22'),
      );
    }
  } finally {
    globalThis.WebSocket = origWs;
  }
});

test('coaps+ws preserves underlying TLS failure cause with and without tls options', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'coap-ws-tls-'));
  const extCa = join(dir, 'ca.cnf');
  const extSrv = join(dir, 'srv.ext');
  writeFileSync(
    extCa,
    '[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=CA\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n',
  );
  writeFileSync(
    extSrv,
    'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n',
  );
  const ssl = (...args) => execFileSync('openssl', args, { stdio: 'pipe' });
  ssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', join(dir, 'ca.key'));
  ssl('req', '-new', '-x509', '-key', join(dir, 'ca.key'), '-subj', '/CN=Test CA', '-days', '1', '-out', join(dir, 'ca.pem'), '-config', extCa);
  ssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', join(dir, 'other-ca.key'));
  ssl('req', '-new', '-x509', '-key', join(dir, 'other-ca.key'), '-subj', '/CN=Other CA', '-days', '1', '-out', join(dir, 'other-ca.pem'), '-config', extCa);
  ssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', join(dir, 'srv.key'));
  ssl('req', '-new', '-key', join(dir, 'srv.key'), '-subj', '/CN=localhost', '-out', join(dir, 'srv.csr'));
  ssl('x509', '-req', '-in', join(dir, 'srv.csr'), '-CA', join(dir, 'ca.pem'), '-CAkey', join(dir, 'ca.key'), '-CAcreateserial', '-days', '1', '-out', join(dir, 'srv.pem'), '-extfile', extSrv);

  const ca = readFileSync(join(dir, 'ca.pem'));
  const otherCa = readFileSync(join(dir, 'other-ca.pem'));
  const key = readFileSync(join(dir, 'srv.key'));
  const cert = readFileSync(join(dir, 'srv.pem'));

  const sockets = new Set();
  const server = createHttpsServer({ key, cert }, (_req, res) => {
    res.writeHead(404);
    res.end();
  });
  server.on('upgrade', (req, socket, head) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    acceptUpgrade(req, socket, 'coap');
    const conn = new Handle('connection.ws', null);
    let freed = false;
    const freeConn = () => {
      if (!freed) {
        freed = true;
        conn.free();
      }
    };
    for (const f of conn.call('poll').send) socket.write(encodeWsFrame(0x02, f));
    attachRawReader(
      socket,
      ({ opcode, payload }) => {
        if (opcode === 0x08 || freed) {
          freeConn();
          socket.end();
          return;
        }
        if (opcode !== 0x02) return;
        const step = conn.call('receive', payload);
        for (const ev of step.events) {
          if (ev.kind === 'request') {
            const s = conn.call('respond', ev.id, { code: 0x45, options: [], payload: Buffer.from('tls-ok') });
            for (const f of s.send) socket.write(encodeWsFrame(0x02, f));
          }
        }
      },
      head,
    );
    socket.on('close', freeConn);
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const uri = `coaps+ws://127.0.0.1:${port}`;

  try {
    const trusted = await connect(uri, { tls: { ca } });
    try {
      const ok = await trusted.get('/ok');
      assert.equal(ok.text(), 'tls-ok');
    } finally {
      trusted.close();
    }

    await assert.rejects(
      connect(uri),
      (err) =>
        err instanceof RequestError &&
        err.reason === 'handshake' &&
        err.cause instanceof Error &&
        /UNABLE_TO_VERIFY_LEAF_SIGNATURE|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN/.test(err.cause.code),
    );
    await assert.rejects(
      connect(uri, { tls: { ca: otherCa } }),
      (err) =>
        err instanceof RequestError &&
        err.reason === 'handshake' &&
        err.cause instanceof Error &&
        /UNABLE_TO_VERIFY_LEAF_SIGNATURE|SELF_SIGNED_CERT_IN_CHAIN/.test(err.cause.code),
    );
    await assert.rejects(
      connect(uri, { tls: { ca, server: 'wrong.example' } }),
      (err) =>
        err instanceof RequestError &&
        err.reason === 'handshake' &&
        err.cause instanceof Error &&
        err.cause.code === 'ERR_TLS_CERT_ALTNAME_INVALID',
    );
  } finally {
    for (const s of sockets) s.destroy();
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    rmSync(dir, { recursive: true, force: true });
  }
});
