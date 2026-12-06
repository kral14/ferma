require('dotenv').config();
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const { WebSocketServer } = require('ws');
const cors = require('cors');
const { Pool } = require('pg');

const PORT = Number(process.env.PORT || 8081);
const AUTH_SECRET = process.env.AUTH_SECRET || 'ferma3d_fallback_secret';
const DATABASE_URL = process.env.DATABASE_URL;

if (!DATABASE_URL) {
  console.error('XƏTA: DATABASE_URL mühit dəyişəni tapılmadı.');
  process.exit(1);
}

const parsedDbUrl = new URL(DATABASE_URL);
const wantsSsl = parsedDbUrl.searchParams.has('sslmode') && parsedDbUrl.searchParams.get('sslmode') !== 'disable';
parsedDbUrl.searchParams.delete('sslmode');

const pool = new Pool({
  connectionString: parsedDbUrl.toString(),
  ssl: wantsSsl ? { rejectUnauthorized: false } : false,
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

const app = express();
app.use(cors({ origin: '*', methods: ['GET', 'POST', 'OPTIONS'], allowedHeaders: ['Content-Type', 'Authorization'] }));
app.use(express.json({ limit: '2mb' }));

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  const parts = String(stored || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, origHex] = parts;
  const orig = Buffer.from(origHex, 'hex');
  const test = crypto.scryptSync(password, salt, 64);
  if (orig.length !== test.length) return false;
  return crypto.timingSafeEqual(orig, test);
}

async function signToken(user) {
  const sid = crypto.randomUUID();
  await pool.query("UPDATE users SET session_id=$2, save_seq=0 WHERE id=$1", [user.id, sid]);
  for (const socket of connections) {
    if (socket.user?.uid === user.id) checkSession(socket);
  }
  const payload = {
    uid: user.id, sid,
    usr: user.username,
    exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24 * 30
  };
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(body).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!payload || !payload.uid || !payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

async function authMiddleware(req, res, next) {
  const hdr = req.headers.authorization || '';
  const token = hdr.startsWith('Bearer ') ? hdr.slice(7).trim() : '';
  const payload = verifyToken(token);
  try {
    if (payload?.sid && await active(payload)) { req.user = payload; return next(); }
  } catch (err) { return next(err); }
  {
    return res.status(401).json({ ok: false, error: 'Sessiya etibarsızdır, yenidən daxil olun.' });
  }

}

function normalizeUsername(raw) {
  return String(raw || '').trim().toLowerCase();
}

async function initSchema() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS farm_saves (
      user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      state_json JSONB NOT NULL,
      saved_at_unix BIGINT NOT NULL DEFAULT 0,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS session_id TEXT, ADD COLUMN IF NOT EXISTS save_seq BIGINT NOT NULL DEFAULT 0");
  console.log('PostgreSQL cədvəlləri (users, farm_saves) hazırdır.');
}

app.get('/api/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true, db: 'connected' });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const username = normalizeUsername(req.body?.username);
    const password = String(req.body?.password || '');

    if (username.length < 3 || username.length > 24 || !/^[a-z0-9_.-]+$/.test(username)) {
      return res.status(400).json({ ok: false, error: 'İstifadəçi adı 3-24 simvol (hərf, rəqəm, _.-) olmalıdır.' });
    }
    if (password.length < 4 || password.length > 64) {
      return res.status(400).json({ ok: false, error: 'Şifrə ən azı 4 simvol olmalıdır.' });
    }

    const exists = await pool.query('SELECT id FROM users WHERE username = $1', [username]);
    if (exists.rowCount > 0) {
      return res.status(409).json({ ok: false, error: 'Bu istifadəçi adı artıq mövcuddur.' });
    }

    const hash = hashPassword(password);
    const ins = await pool.query(
      'INSERT INTO users (username, password_hash) VALUES ($1, $2) RETURNING id, username',
      [username, hash]
    );
    const user = ins.rows[0];
    const token = await signToken(user);

    const initialJson = req.body?.stateJson;
    if (initialJson && typeof initialJson === 'string' && initialJson.length > 10) {
      const parsed = JSON.parse(initialJson);
      await pool.query(
        `INSERT INTO farm_saves (user_id, state_json, saved_at_unix, updated_at)
         VALUES ($1, $2::jsonb, $3, NOW())
         ON CONFLICT (user_id) DO UPDATE SET state_json = EXCLUDED.state_json, saved_at_unix = EXCLUDED.saved_at_unix, updated_at = NOW()`,
        [user.id, JSON.stringify(parsed), Number(req.body?.savedAtUnix || Math.floor(Date.now() / 1000))]
      );
    }

    res.json({ ok: true, userId: user.id, username: user.username, token, stateJson: '' });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ ok: false, error: 'Server xətası: qeydiyyat alınmadı.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const username = normalizeUsername(req.body?.username);
    const password = String(req.body?.password || '');

    if (!username || !password) {
      return res.status(400).json({ ok: false, error: 'İstifadəçi adı və şifrə daxil edin.' });
    }

    const q = await pool.query('SELECT id, username, password_hash FROM users WHERE username = $1', [username]);
    if (q.rowCount === 0 || !verifyPassword(password, q.rows[0].password_hash)) {
      return res.status(401).json({ ok: false, error: 'İstifadəçi adı və ya şifrə yanlışdır.' });
    }

    const user = q.rows[0];
    const token = await signToken(user);

    const saveQ = await pool.query('SELECT state_json FROM farm_saves WHERE user_id = $1', [user.id]);
    const stateJson = saveQ.rowCount > 0 ? JSON.stringify(saveQ.rows[0].state_json) : '';

    res.json({ ok: true, userId: user.id, username: user.username, token, stateJson });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ ok: false, error: 'Server xətası: giriş alınmadı.' });
  }
});

app.get('/api/auth/me', authMiddleware, async (req, res) => {
  try {
    const uq = await pool.query('SELECT id, username FROM users WHERE id = $1', [req.user.uid]);
    if (uq.rowCount === 0) {
      return res.status(401).json({ ok: false, error: 'Hesab tapılmadı.' });
    }
    const saveQ = await pool.query('SELECT state_json FROM farm_saves WHERE user_id = $1', [req.user.uid]);
    const stateJson = saveQ.rowCount > 0 ? JSON.stringify(saveQ.rows[0].state_json) : '';
    res.json({ ok: true, userId: uq.rows[0].id, username: uq.rows[0].username, stateJson });
  } catch (err) {
    console.error('Me error:', err);
    res.status(500).json({ ok: false, error: 'Server xətası.' });
  }
});

app.get('/api/farm/load', authMiddleware, async (req, res) => {
  try {
    const saveQ = await pool.query('SELECT state_json, saved_at_unix FROM farm_saves WHERE user_id = $1', [req.user.uid]);
    if (saveQ.rowCount === 0) {
      return res.json({ ok: true, stateJson: '', savedAtUnix: 0 });
    }
    res.json({
      ok: true,
      stateJson: JSON.stringify(saveQ.rows[0].state_json),
      savedAtUnix: Number(saveQ.rows[0].saved_at_unix || 0)
    });
  } catch (err) {
    console.error('Load error:', err);
    res.status(500).json({ ok: false, error: 'Yükləmə xətası.' });
  }
});

app.post('/api/farm/save', authMiddleware, async (req, res) => {
  try {
    const stateJsonStr = req.body?.stateJson;
    if (!stateJsonStr || typeof stateJsonStr !== 'string') {
      return res.status(400).json({ ok: false, error: 'Boş oyun datası.' });
    }
    let parsed;
    try {
      parsed = JSON.parse(stateJsonStr);
    } catch {
      return res.status(400).json({ ok: false, error: 'Yanlış JSON formatı.' });
    }

    const savedAtUnix = Number(req.body?.savedAtUnix || Math.floor(Date.now() / 1000));
    const result = await storeSave(req.user, parsed, savedAtUnix, null);
    if (result !== 'ack') return res.status(result === 'revoked' ? 401 : 409).json({ok:false, error:result});
    res.json({ ok: true, savedAtUnix });
  } catch (err) {
    console.error('Save error:', err);
    res.status(500).json({ ok: false, error: 'Yadda saxlama xətası.' });
  }
});

// Unity WebGL Static Faylları (Gzip & Brotli MIME/Encoding dəstəyi ilə)
const publicDir = path.join(__dirname, 'public');
app.use(express.static(publicDir, {
  index: 'index.html',
  setHeaders(res, filePath) {
    if (filePath.endsWith('.gz')) {
      res.setHeader('Content-Encoding', 'gzip');
      if (filePath.endsWith('.wasm.gz')) res.setHeader('Content-Type', 'application/wasm');
      else if (filePath.endsWith('.js.gz')) res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
      else if (filePath.endsWith('.data.gz')) res.setHeader('Content-Type', 'application/octet-stream');
    } else if (filePath.endsWith('.unityweb')) {
      res.setHeader('Content-Encoding', 'gzip');
      if (filePath.endsWith('.wasm.unityweb')) res.setHeader('Content-Type', 'application/wasm');
      else if (filePath.endsWith('.js.unityweb')) res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
      else if (filePath.endsWith('.data.unityweb')) res.setHeader('Content-Type', 'application/octet-stream');
    } else if (filePath.endsWith('.br')) {
      res.setHeader('Content-Encoding', 'br');
      if (filePath.endsWith('.wasm.br')) res.setHeader('Content-Type', 'application/wasm');
      else if (filePath.endsWith('.js.br')) res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
      else if (filePath.endsWith('.data.br')) res.setHeader('Content-Type', 'application/octet-stream');
    } else if (filePath.endsWith('.wasm')) {
      res.setHeader('Content-Type', 'application/wasm');
    }

    if (filePath.endsWith('index.html') || filePath.includes(`${path.sep}Build${path.sep}`)) {
      res.setHeader('Cache-Control', 'no-cache');
    }
  }
}));

app.get('/', (_req, res) => {
  const idx = path.join(publicDir, 'index.html');
  if (fs.existsSync(idx)) return res.sendFile(idx);
  res.status(200).send(
    '<h2>Ferma 3D API Aktivdir</h2><p>WebGL build fayllarını <code>public/</code> qovluğuna əlavə edib yenidən deploy edin. API status: <a href="/api/health">/api/health</a></p>'
  );
});

const connections = new Set();

async function active(user) {
  const result = await pool.query('SELECT 1 FROM users WHERE id=$1 AND session_id=$2', [user.uid, user.sid]);
  return result.rowCount > 0;
}

async function storeSave(user, state, timestamp, seq) {
  const db = await pool.connect();
  try {
    await db.query('BEGIN');
    const {rows} = await db.query('SELECT session_id, save_seq FROM users WHERE id=$1 FOR UPDATE', [user.uid]);
    let result = 'revoked';
    if (rows[0]?.session_id === user.sid) {
      const previous = Number(rows[0].save_seq);
      result = 'ack';
      if (seq === null && previous > 0) result = 'socket_required';
      else if (seq === null || seq > previous) {
        await db.query(`INSERT INTO farm_saves(user_id,state_json,saved_at_unix) VALUES($1,$2,$3)
          ON CONFLICT(user_id) DO UPDATE SET state_json=EXCLUDED.state_json,
          saved_at_unix=EXCLUDED.saved_at_unix,updated_at=NOW()`, [user.uid, JSON.stringify(state),timestamp]);
        if (seq !== null) await db.query('UPDATE users SET save_seq=$2 WHERE id=$1',[user.uid,seq]);
      }
    }
    await db.query('COMMIT');
    return result;
  } catch (err) {
    await db.query('ROLLBACK');
    throw err;
  } finally { db.release(); }
}

async function checkSession(socket) {
  try {
    if (socket.user.exp <= Date.now()/1000 || !await active(socket.user)) socket.close(4001,'revoked');
    else if (socket.readyState === 1) socket.send(JSON.stringify({type:'heartbeat'}));
  } catch { socket.close(1011,'database unavailable'); }
}

function attachSockets(server) {
  const ws = new WebSocketServer({server, path:'/api/farm/socket', maxPayload: 2*1024*1024});
  ws.on('connection', socket => {
    connections.add(socket);
    const deadline = setTimeout(() => socket.close(4001,'authentication required'),10000);
    socket.on('close', () => { clearTimeout(deadline); connections.delete(socket); });
    socket.on('error', () => socket.terminate());
    let busy = false;
    socket.on('message', async raw => {
      if (busy) return socket.close(1008,'wait for acknowledgment');
      busy = true;
      try {
        const msg = JSON.parse(raw.toString());
        if (!socket.user) {
          const user = verifyToken(msg.token);
          if (!user?.sid || !await active(user)) return socket.close(4001,'revoked');
          socket.user = user;
          clearTimeout(deadline);
          socket.send(JSON.stringify({type:'ready'}));
        } else {
          if (socket.user.exp <= Date.now()/1000) return socket.close(4001,'expired');
          if (!Number.isSafeInteger(msg.seq) || msg.seq < 1 || typeof msg.stateJson !== 'string')
            return socket.close(1008,'invalid save');
          const state = JSON.parse(msg.stateJson);
          const result = await storeSave(socket.user,state,Math.floor(Date.now()/1000),msg.seq);
          if (result === 'revoked') return socket.close(4001,'revoked');
          socket.send(JSON.stringify({type:'ack',seq:msg.seq}));
        }
      } catch { socket.close(1011,'save failed'); }
      finally { busy = false; }
    });
  });
  setInterval(() => { for (const socket of connections) if (socket.user) checkSession(socket); },5000).unref();
}

initSchema()
  .then(() => {
    const server = app.listen(PORT, '0.0.0.0', () => {
      console.log(`FermaServer işləyir: http://0.0.0.0:${PORT}`);
    });
    attachSockets(server);
  })
  .catch((err) => {
    console.error('PostgreSQL başlanğıc xətası:', err);
    process.exit(1);
  });
