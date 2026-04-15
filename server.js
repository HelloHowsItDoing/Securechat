const express = require('express');
const http    = require('http');
const { Server } = require('socket.io');
const bcrypt  = require('bcrypt');
const { v4: uuidv4 } = require('uuid');
const fs      = require('fs');
const path    = require('path');

const app    = express();
const server = http.createServer(app);
const io     = new Server(server, { cors: { origin: '*' } });

app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ── Persistent storage (JSON file) ──────────────────────────────────────────
// NOTE: On Render's free tier the disk resets on each deploy.
// For permanent storage, swap this out for a free Render PostgreSQL database.
const DATA_FILE = path.join(__dirname, 'data.json');
let db = { users: {}, messages: [] };

if (fs.existsSync(DATA_FILE)) {
  try { db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); }
  catch (e) { console.error('Could not parse data.json, starting fresh.'); }
}

function saveDb() {
  try { fs.writeFileSync(DATA_FILE, JSON.stringify(db)); }
  catch (e) { console.error('Failed to save data.json:', e.message); }
}

// Track online users: username → socketId
const online = {};

// ── REST API ─────────────────────────────────────────────────────────────────

// Register a new user
// The client generates an ECDH key pair, wraps the private key with a
// password-derived AES key, and sends ONLY the encrypted private key +
// public key to the server. The server never sees the raw private key.
app.post('/api/register', async (req, res) => {
  try {
    const { username, password, publicKeyJwk, wrappedPrivateKey, wrapSalt, wrapIv } = req.body;

    if (!username || !password || !publicKeyJwk || !wrappedPrivateKey || !wrapSalt || !wrapIv)
      return res.status(400).json({ error: 'Missing required fields.' });

    if (username.length < 3 || username.length > 20)
      return res.status(400).json({ error: 'Username must be 3–20 characters.' });

    if (!/^[a-zA-Z0-9_]+$/.test(username))
      return res.status(400).json({ error: 'Username: letters, numbers, and underscores only.' });

    if (password.length < 6)
      return res.status(400).json({ error: 'Password must be at least 6 characters.' });

    if (db.users[username])
      return res.status(409).json({ error: 'Username already taken.' });

    const passwordHash = await bcrypt.hash(password, 12);

    db.users[username] = {
      username,
      passwordHash,
      publicKeyJwk,
      wrappedPrivateKey,
      wrapSalt,
      wrapIv,
      createdAt: Date.now()
    };

    saveDb();
    res.json({ success: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error during registration.' });
  }
});

// Login – verify password, return key material so the client can unwrap its private key
app.post('/api/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password)
      return res.status(400).json({ error: 'Missing username or password.' });

    const user = db.users[username];
    if (!user) return res.status(401).json({ error: 'Invalid username or password.' });

    const valid = await bcrypt.compare(password, user.passwordHash);
    if (!valid) return res.status(401).json({ error: 'Invalid username or password.' });

    // Return key data so the client can reconstruct its private key
    res.json({
      username:          user.username,
      publicKeyJwk:      user.publicKeyJwk,
      wrappedPrivateKey: user.wrappedPrivateKey,
      wrapSalt:          user.wrapSalt,
      wrapIv:            user.wrapIv
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error during login.' });
  }
});

// List all users except the requester (with online status)
app.get('/api/users/:me', (req, res) => {
  const users = Object.values(db.users)
    .filter(u => u.username !== req.params.me)
    .map(u => ({ username: u.username, online: !!online[u.username] }));
  res.json(users);
});

// Get a specific user's public key (needed to derive shared ECDH secret)
app.get('/api/pubkey/:username', (req, res) => {
  const user = db.users[req.params.username];
  if (!user) return res.status(404).json({ error: 'User not found.' });
  res.json({ publicKeyJwk: user.publicKeyJwk });
});

// Fetch message history between two users
app.get('/api/messages/:a/:b', (req, res) => {
  const { a, b } = req.params;
  const msgs = db.messages
    .filter(m => (m.from === a && m.to === b) || (m.from === b && m.to === a))
    .sort((x, y) => x.timestamp - y.timestamp);
  res.json(msgs);
});

// Send a message (stored encrypted on the server)
app.post('/api/messages', (req, res) => {
  const { from, to, ciphertext, iv } = req.body;

  if (!from || !to || !ciphertext || !iv)
    return res.status(400).json({ error: 'Missing fields.' });

  if (!db.users[from] || !db.users[to])
    return res.status(404).json({ error: 'User not found.' });

  const msg = { id: uuidv4(), from, to, ciphertext, iv, timestamp: Date.now() };
  db.messages.push(msg);
  saveDb();

  // Push to recipient in real-time if online
  if (online[to])   io.to(online[to]).emit('new_message', msg);
  if (online[from]) io.to(online[from]).emit('message_sent', msg);

  res.json(msg);
});

// ── Socket.io ─────────────────────────────────────────────────────────────────
io.on('connection', socket => {
  socket.on('join', username => {
    online[username] = socket.id;
    io.emit('user_status', { username, online: true });
    console.log(`[+] ${username} connected`);
  });

  socket.on('disconnect', () => {
    const username = Object.keys(online).find(k => online[k] === socket.id);
    if (username) {
      delete online[username];
      io.emit('user_status', { username, online: false });
      console.log(`[-] ${username} disconnected`);
    }
  });
});

// ── Start ────────────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`SecureChat running → http://localhost:${PORT}`));
