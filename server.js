// Ephemeral 1-to-1 chat server.
// Persistent storage: ONLY username + bcrypt PIN hash + created_at (SQLite).
// Everything else (online users, requests, rooms, messages) lives in RAM only.

const path = require('path');
const crypto = require('crypto');
const http = require('http');
const express = require('express');
const { Server } = require('socket.io');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { DatabaseSync } = require('node:sqlite');

const PORT = process.env.PORT || 3000;
// Set JWT_SECRET in production. Random fallback means tokens reset on restart (fine for this app).
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'users.db');

// ---------- Persistent layer: users only ----------
const db = new DatabaseSync(DB_PATH);
db.exec(`CREATE TABLE IF NOT EXISTS users (
  username   TEXT PRIMARY KEY COLLATE NOCASE,
  pin_hash   TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)`);
const insertUser = (username, hash) =>
  db.prepare('INSERT INTO users (username, pin_hash) VALUES (?, ?)').run(username, hash);
const findUser = (username) =>
  db.prepare('SELECT username, pin_hash FROM users WHERE username = ?').get(username);

// ---------- Volatile layer: RAM only ----------
const activeUsers = new Map();   // username(lowercase) -> socket.id
const pendingRequests = new Map(); // targetLower -> Set(fromLower)  (incoming requests)
const rooms = new Map();         // roomId -> [socketIdA, socketIdB]
const userRoom = new Map();      // username(lowercase) -> roomId

// ---------- Rate limiting for PIN attempts (RAM) ----------
const attempts = new Map(); // key -> { count, resetAt }
const MAX_ATTEMPTS = 5;
const WINDOW_MS = 10 * 60 * 1000;
function limited(key) {
  const now = Date.now();
  const a = attempts.get(key);
  if (!a || a.resetAt < now) return false;
  return a.count >= MAX_ATTEMPTS;
}
function fail(key) {
  const now = Date.now();
  const a = attempts.get(key);
  if (!a || a.resetAt < now) attempts.set(key, { count: 1, resetAt: now + WINDOW_MS });
  else a.count++;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of attempts) if (v.resetAt < now) attempts.delete(k);
}, 60 * 1000).unref();

const USERNAME_RE = /^[a-zA-Z0-9_]{3,20}$/;
const PIN_RE = /^.{4,64}$/; // 4-digit PIN or longer password

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '2kb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/vendor/@noble', express.static(path.join(__dirname, 'node_modules', '@noble')));

app.post('/register', async (req, res) => {
  const { username, pin } = req.body || {};
  if (typeof username !== 'string' || !USERNAME_RE.test(username))
    return res.status(400).json({ error: 'Username must be 3-20 letters, numbers or underscore.' });
  if (typeof pin !== 'string' || !PIN_RE.test(pin))
    return res.status(400).json({ error: 'PIN/password must be at least 4 characters.' });
  if (findUser(username)) return res.status(409).json({ error: 'Username already taken.' });
  const hash = await bcrypt.hash(pin, 10);
  try {
    insertUser(username, hash);
  } catch {
    return res.status(409).json({ error: 'Username already taken.' });
  }
  res.json({ token: jwt.sign({ u: username }, JWT_SECRET, { expiresIn: '12h' }), username });
});

app.post('/login', async (req, res) => {
  const { username, pin } = req.body || {};
  if (typeof username !== 'string' || typeof pin !== 'string')
    return res.status(400).json({ error: 'Missing credentials.' });
  const key = `${req.ip}|${username.toLowerCase()}`;
  if (limited(key)) return res.status(429).json({ error: 'Too many attempts. Try again in 10 minutes.' });
  const row = findUser(username);
  const ok = row && (await bcrypt.compare(pin, row.pin_hash));
  if (!ok) {
    fail(key);
    return res.status(401).json({ error: 'Invalid username or PIN.' });
  }
  attempts.delete(key);
  res.json({ token: jwt.sign({ u: row.username }, JWT_SECRET, { expiresIn: '12h' }), username: row.username });
});

const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 16 * 1024 });

io.use((socket, next) => {
  try {
    const { u } = jwt.verify(socket.handshake.auth && socket.handshake.auth.token, JWT_SECRET);
    const row = findUser(u);
    if (!row) return next(new Error('unauthorized'));
    socket.data.username = row.username;
    socket.data.key = row.username.toLowerCase();
    next();
  } catch {
    next(new Error('unauthorized'));
  }
});

function socketOf(key) {
  const id = activeUsers.get(key);
  return id ? io.sockets.sockets.get(id) : undefined;
}

function destroyRoom(key, reason) {
  const roomId = userRoom.get(key);
  if (!roomId) return;
  const members = rooms.get(roomId) || [];
  rooms.delete(roomId);
  for (const sid of members) {
    const s = io.sockets.sockets.get(sid);
    if (!s) continue;
    userRoom.delete(s.data.key);
    s.leave(roomId);
    s.emit('room_destroyed', { reason });
  }
  userRoom.delete(key);
}

function clearRequestsInvolving(key) {
  pendingRequests.delete(key);
  for (const set of pendingRequests.values()) set.delete(key);
}

io.on('connection', (socket) => {
  const me = socket.data.key;

  // One active session per username: kick the old one.
  const old = socketOf(me);
  if (old && old.id !== socket.id) {
    old.emit('kicked', { reason: 'Logged in from another place.' });
    destroyRoom(me, 'peer_left');
    old.disconnect(true);
  }
  activeUsers.set(me, socket.id);
  socket.emit('ready', { username: socket.data.username });

  socket.on('send_request', (target, ack) => {
    ack = typeof ack === 'function' ? ack : () => {};
    if (typeof target !== 'string') return ack({ error: 'Invalid username.' });
    const t = target.replace(/^@/, '').trim().toLowerCase();
    if (!USERNAME_RE.test(t)) return ack({ error: 'Invalid username.' });
    if (t === me) return ack({ error: "You can't chat with yourself." });
    if (userRoom.has(me)) return ack({ error: 'You are already in a chat.' });
    const ts = socketOf(t);
    if (!ts) return ack({ error: 'User is offline.' });
    if (userRoom.has(t)) return ack({ error: 'User is busy in another chat.' });
    if (!pendingRequests.has(t)) pendingRequests.set(t, new Set());
    pendingRequests.get(t).add(me);
    ts.emit('incoming_request', { from: socket.data.username });
    ack({ ok: true });
  });

  socket.on('accept_request', (from, ack) => {
    ack = typeof ack === 'function' ? ack : () => {};
    const f = String(from || '').replace(/^@/, '').toLowerCase();
    const set = pendingRequests.get(me);
    if (!set || !set.has(f)) return ack({ error: 'Request expired.' });
    set.delete(f);
    const fs = socketOf(f);
    if (!fs) return ack({ error: 'User went offline.' });
    if (userRoom.has(me) || userRoom.has(f)) return ack({ error: 'Someone is already in a chat.' });
    const roomId = 'room_' + crypto.randomBytes(8).toString('hex');
    rooms.set(roomId, [socket.id, fs.id]);
    userRoom.set(me, roomId);
    userRoom.set(f, roomId);
    socket.join(roomId);
    fs.join(roomId);
    // Starting a chat voids all other pending requests for both users.
    clearRequestsInvolving(me);
    clearRequestsInvolving(f);
    fs.emit('request_accepted', { by: socket.data.username, roomId });
    socket.emit('chat_started', { peer: fs.data.username, roomId });
    ack({ ok: true });
  });

  socket.on('reject_request', (from) => {
    const f = String(from || '').replace(/^@/, '').toLowerCase();
    const set = pendingRequests.get(me);
    if (!set || !set.delete(f)) return;
    const fs = socketOf(f);
    if (fs) fs.emit('request_rejected', { by: socket.data.username });
  });

  socket.on('pqc_pubkey', (data) => {
    const roomId = userRoom.get(me);
    if (!roomId || !data || typeof data.pk !== 'string' || data.pk.length > 4096) return;
    socket.to(roomId).emit('pqc_pubkey', { from: socket.data.username, pk: data.pk });
  });

  socket.on('pqc_kem_ct', (data) => {
    const roomId = userRoom.get(me);
    if (!roomId || !data || typeof data.ct !== 'string' || data.ct.length > 4096) return;
    socket.to(roomId).emit('pqc_kem_ct', { from: socket.data.username, ct: data.ct });
  });

  socket.on('send_message', (payload, ack) => {
    ack = typeof ack === 'function' ? ack : () => {};
    const roomId = userRoom.get(me);
    if (!roomId) return ack({ error: 'No active chat.' });
    if (
      !payload ||
      typeof payload !== 'object' ||
      typeof payload.iv !== 'string' ||
      typeof payload.ct !== 'string' ||
      !Number.isInteger(payload.seq) ||
      payload.seq < 0 ||
      payload.iv.length === 0 ||
      payload.iv.length > 64 ||
      payload.ct.length === 0 ||
      payload.ct.length > 8192
    ) {
      return ack({ error: 'Encrypted payload required.' });
    }
    // Relay ciphertext only. Server never sees plaintext.
    socket.to(roomId).emit('message', {
      from: socket.data.username,
      iv: payload.iv,
      ct: payload.ct,
      seq: payload.seq,
      ts: Date.now()
    });
    ack({ ok: true });
  });

  socket.on('typing', (isTyping) => {
    const roomId = userRoom.get(me);
    if (roomId) socket.to(roomId).emit('typing', !!isTyping);
  });

  socket.on('end_chat', () => destroyRoom(me, 'ended'));

  socket.on('disconnect', () => {
    if (activeUsers.get(me) === socket.id) {
      activeUsers.delete(me);
      destroyRoom(me, 'peer_left');
      clearRequestsInvolving(me);
    }
  });
});

server.listen(PORT, () => console.log(`Ephemeral chat running on http://localhost:${PORT}`));

module.exports = { server, io };
