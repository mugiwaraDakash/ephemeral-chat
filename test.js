// End-to-end test: spawns the server on a temp DB and drives it with two socket clients.
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { io } = require('socket.io-client');
const assert = require('assert');

const PORT = 3999;
const DB = path.join(os.tmpdir(), `chat-test-${Date.now()}.db`);
const base = `http://localhost:${PORT}`;
const post = (p, b) => fetch(base + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) }).then(async r => ({ status: r.status, body: await r.json() }));
const once = (s, ev) => new Promise(res => s.once(ev, res));
const emit = (s, ev, arg) => new Promise(res => s.emit(ev, arg, res));
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

(async () => {
  const srv = spawn('node', ['server.js'], { env: { ...process.env, PORT, DB_PATH: DB }, stdio: 'inherit' });
  await sleep(1200);
  try {
    // register / login
    let r = await post('/register', { username: 'alice', pin: '1234' }); assert.equal(r.status, 200);
    const tokA = r.body.token;
    r = await post('/register', { username: 'Alice', pin: '9999' }); assert.equal(r.status, 409, 'case-insensitive duplicate');
    r = await post('/register', { username: 'bob', pin: '4321' }); const tokB = r.body.token;
    r = await post('/login', { username: 'alice', pin: 'wrong' }); assert.equal(r.status, 401);
    r = await post('/login', { username: 'alice', pin: '1234' }); assert.equal(r.status, 200);
    console.log('ok auth');

    // rate limit
    for (let i = 0; i < 5; i++) await post('/login', { username: 'bob', pin: 'nope' });
    r = await post('/login', { username: 'bob', pin: '4321' }); assert.equal(r.status, 429, 'rate limited');
    console.log('ok rate limit');

    // bad token rejected
    const bad = io(base, { auth: { token: 'garbage' }, reconnection: false });
    await once(bad, 'connect_error'); bad.close();
    console.log('ok bad token rejected');

    const a = io(base, { auth: { token: tokA }, reconnection: false });
    const b = io(base, { auth: { token: tokB }, reconnection: false });
    await Promise.all([once(a, 'ready'), once(b, 'ready')]);

    // offline / self
    assert.equal((await emit(a, 'send_request', 'ghost')).error, 'User is offline.');
    assert.equal((await emit(a, 'send_request', 'alice')).error, "You can't chat with yourself.");

    // reject flow
    let inc = once(b, 'incoming_request'), rej = once(a, 'request_rejected');
    assert.ok((await emit(a, 'send_request', '@bob')).ok);
    assert.equal((await inc).from, 'alice');
    b.emit('reject_request', 'alice');
    assert.equal((await rej).by, 'bob');
    // messaging without room fails
    assert.equal((await emit(a, 'send_message', 'hi')).error, 'No active chat.');
    console.log('ok reject');

    // accept flow + PQC handshake
    const { PqcSession } = await import('./public/pqc.js');
    inc = once(b, 'incoming_request');
    await emit(a, 'send_request', 'bob'); await inc;
    const accepted = once(a, 'request_accepted'), started = once(b, 'chat_started');
    assert.ok((await emit(b, 'accept_request', 'alice')).ok);
    const [accData, startData] = await Promise.all([accepted, started]);

    const pqcA = new PqcSession(accData.roomId, 'alice');
    const pqcB = new PqcSession(startData.roomId, 'bob');
    const pubPromise = once(a, 'pqc_pubkey');
    const ctPromise = once(b, 'pqc_kem_ct');
    b.emit('pqc_pubkey', { pk: pqcB.generateKeypair() });
    const { pk } = await pubPromise;
    const kemCt = await pqcA.encapsulate(pk);
    a.emit('pqc_kem_ct', { ct: kemCt });
    const { ct } = await ctPromise;
    await pqcB.decapsulate(ct);
    assert.ok(pqcA.ready && pqcB.ready, 'both PQC sessions ready');
    assert.equal(pqcA.fingerprint, pqcB.fingerprint, 'matching safety codes');
    console.log('ok pqc handshake (' + pqcA.fingerprint + ')');

    // third party can't butt in
    const tokC = (await post('/register', { username: 'carol', pin: '1111' })).body.token;
    const c = io(base, { auth: { token: tokC }, reconnection: false });
    await once(c, 'ready');
    assert.equal((await emit(c, 'send_request', 'bob')).error, 'User is busy in another chat.');
    assert.equal((await emit(c, 'send_message', { iv: 'x', ct: 'y', seq: 0 })).error, 'No active chat.');

    // plaintext rejected
    assert.equal((await emit(a, 'send_message', 'plaintext')).error, 'Encrypted payload required.');

    // encrypted messages
    let m = once(b, 'message');
    const enc1 = await pqcA.encrypt('hello bob');
    await emit(a, 'send_message', enc1);
    const rx1 = await m;
    assert.ok(!JSON.stringify(rx1).includes('hello bob'), 'ciphertext only on wire');
    assert.equal(await pqcB.decrypt(rx1.from, rx1), 'hello bob');

    // replay & tamper rejected
    await assert.rejects(() => pqcB.decrypt(rx1.from, rx1), /Replayed/);
    await assert.rejects(() => pqcB.decrypt(rx1.from, { ...rx1, seq: 99, ct: 'AAAA' }));

    m = once(a, 'message');
    await emit(b, 'send_message', await pqcB.encrypt('hi alice'));
    const rx2 = await m;
    assert.equal(await pqcA.decrypt(rx2.from, rx2), 'hi alice');
    console.log('ok pqc encrypted messaging');

    // end chat destroys room on both sides
    const dA = once(a, 'room_destroyed'), dB = once(b, 'room_destroyed');
    a.emit('end_chat'); await Promise.all([dA, dB]);
    assert.equal((await emit(b, 'send_message', 'still there?')).error, 'No active chat.');
    console.log('ok end chat');

    // disconnect destroys room
    inc = once(b, 'incoming_request'); await emit(a, 'send_request', 'bob'); await inc;
    await emit(b, 'accept_request', 'alice');
    const gone = once(b, 'room_destroyed'); a.disconnect();
    assert.equal((await gone).reason, 'peer_left');
    await sleep(100);
    assert.equal((await emit(c, 'send_request', 'alice')).error, 'User is offline.');
    console.log('ok disconnect cleanup');

    b.close(); c.close(); await sleep(200);

    // storage check: only users table, and no message text anywhere in the DB file
    const { DatabaseSync } = require('node:sqlite');
    const db = new DatabaseSync(DB);
    const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(t => t.name);
    assert.deepEqual(tables, ['users']);
    const raw = fs.readFileSync(DB).toString('latin1');
    for (const s of ['hello bob', 'hi alice', 'still there?']) assert.ok(!raw.includes(s), 'message leaked: ' + s);
    const cols = db.prepare('PRAGMA table_info(users)').all().map(c => c.name);
    assert.deepEqual(cols, ['username', 'pin_hash', 'created_at']);
    console.log('ok storage: only', cols.join(', '));
    console.log('\nALL TESTS PASSED');
  } catch (e) {
    console.error('TEST FAILED:', e);
    process.exitCode = 1;
  } finally {
    srv.kill(); try { fs.unlinkSync(DB); } catch {}
    process.exit(process.exitCode || 0);
  }
})();
