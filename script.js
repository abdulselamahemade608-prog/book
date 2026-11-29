const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { Pool } = require('pg');

const app = express();
app.use(express.json());
app.use(cookieParser());

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 3,
});

const SECRET = process.env.SESSION_SECRET;
const MAX_BOOKS = parseInt(process.env.MAX_BOOKS || '5', 10);
const MOCK = process.env.FAYDA_MOCK === 'true';
const isProd = process.env.NODE_ENV === 'production' || !!process.env.VERCEL;

const OTP_TTL_MIN = 5;
const MAX_ATTEMPTS = 5;
const RESEND_SECONDS = 60;

// ---------- ሰንጠረዦችን በራስ ፍጠር ----------
let schemaPromise = null;
function ready() {
  if (!schemaPromise) {
    schemaPromise = pool
      .query(`
        CREATE TABLE IF NOT EXISTS users (
          id SERIAL PRIMARY KEY,
          fayda_hash TEXT NOT NULL UNIQUE,
          fayda_last4 TEXT NOT NULL,
          full_name TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'verified',
          created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
          last_login TIMESTAMPTZ,
          done_at TIMESTAMPTZ
        );
        CREATE TABLE IF NOT EXISTS books (
          id SERIAL PRIMARY KEY,
          title TEXT NOT NULL,
          author TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS user_books (
          user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          book_id INT NOT NULL REFERENCES books(id) ON DELETE CASCADE,
          PRIMARY KEY (user_id, book_id)
        );
        CREATE TABLE IF NOT EXISTS otp_requests (
          txn_id TEXT PRIMARY KEY,
          fan_hash TEXT NOT NULL,
          otp_hash TEXT,
          attempts INT NOT NULL DEFAULT 0,
          expires_at TIMESTAMPTZ NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        );
        CREATE INDEX IF NOT EXISTS otp_fan_idx ON otp_requests (fan_hash, created_at);
      `)
      .catch((e) => {
        schemaPromise = null;
        throw e;
      });
  }
  return schemaPromise;
}

app.use('/api', async (req, res, next) => {
  try {
    await ready();
    next();
  } catch (e) {
    console.error('DB error', e);
    res.status(500).json({ error: 'Database error' });
  }
});

// ---------- helpers ----------
const hmac = (v) => crypto.createHmac('sha256', SECRET).update(String(v)).digest('hex');
const normFan = (v) => String(v || '').replace(/[\s-]/g, '');
const validFan = (v) => /^\d{12}$|^\d{16}$/.test(v);

function setSession(res, name, payload, hours) {
  const token = jwt.sign(payload, SECRET, { expiresIn: `${hours}h` });
  res.cookie(name, token, {
    httpOnly: true,
    secure: isProd,
    sameSite: 'lax',
    maxAge: hours * 3600 * 1000,
    path: '/',
  });
}

function readSession(req, name) {
  try {
    return jwt.verify(req.cookies[name], SECRET);
  } catch {
    return null;
  }
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function requireAdmin(req, res, next) {
  const s = readSession(req, 'adm');
  if (!s || s.role !== 'admin') return res.status(401).json({ error: 'Admin login required' });
  next();
}

function requireUser(req, res, next) {
  const s = readSession(req, 'usr');
  if (!s || !s.uid) return res.status(401).json({ error: 'እባክዎ መጀመሪያ ይግቡ' });
  req.uid = s.uid;
  next();
}

const wrap = (fn) => (req, res) =>
  fn(req, res).catch((e) => {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  });

function getPrivateKey() {
  if (process.env.FAYDA_PRIVATE_KEY_JWK) {
    const jwk = JSON.parse(Buffer.from(process.env.FAYDA_PRIVATE_KEY_JWK, 'base64').toString('utf8'));
    return crypto.createPrivateKey({ key: jwk, format: 'jwk' });
  }
  return (process.env.FAYDA_PRIVATE_KEY || '').replace(/\\n/g, '\n');
}

// =====================================================================
//  FAYDA ADAPTER  -  ከፋይዳ ዶክመንትህ ጋር እዚህ ያስተካክሉ
//  (FAYDA_MOCK=true ሲሆን ይህ ክፍል አይጠራም)
// =====================================================================
async function faydaCall(url, payload) {
  const headers = { 'Content-Type': 'application/json' };
  const id = process.env.FAYDA_CLIENT_ID;
  if (id && (process.env.FAYDA_PRIVATE_KEY || process.env.FAYDA_PRIVATE_KEY_JWK)) {
    // JWT በPrivate Key የሚፈርመው Backend ላይ ብቻ ነው
    headers.Authorization =
      'Bearer ' +
      jwt.sign({}, getPrivateKey(), {
        algorithm: 'RS256',
        issuer: id,
        subject: id,
        audience: url,
        expiresIn: '5m',
        jwtid: crypto.randomUUID(),
      });
  }
  const r = await fetch(url, { method: 'POST', headers, body: JSON.stringify(payload) });
  const data = await r.json().catch(() => ({}));
  return { ok: r.ok, data };
}

// OTP መላክ ተሳክቷል?
const faydaSendOk = (r) =>
  r.ok && !(r.data && Array.isArray(r.data.errors) && r.data.errors.length);

// OTP ማረጋገጫ ተሳክቷል?
const faydaVerifyOk = (r) =>
  faydaSendOk(r) &&
  [r.data?.response?.authStatus, r.data?.authStatus, r.data?.verified].some((v) => v === true);

// ከፋይዳ መልስ ስም ካለ ውሰድ
const pickName = (d) =>
  String((d && (d.response?.name || d.name || d.full_name)) || '').trim().slice(0, 100);
// =====================================================================

// ---------- AUTH: OTP ----------
app.post('/api/auth/send-otp', wrap(async (req, res) => {
  const fan = normFan((req.body || {}).fan);
  if (!validFan(fan)) {
    return res.status(400).json({ error: 'የፋይዳ ቁጥር 12 ወይም 16 አሃዝ መሆን አለበት' });
  }
  const fh = hmac(fan);

  const recent = await pool.query(
    `SELECT 1 FROM otp_requests WHERE fan_hash=$1 AND created_at > now() - interval '${RESEND_SECONDS} seconds'`,
    [fh]
  );
  if (recent.rows.length) {
    return res.status(429).json({ error: `እባክዎ ${RESEND_SECONDS} ሰከንድ ይጠብቁ` });
  }
  await pool.query(`DELETE FROM otp_requests WHERE expires_at < now() - interval '1 day'`);

  const txn = crypto.randomUUID();
  let devOtp = null;
  let otpHash = null;

  if (MOCK) {
    devOtp = String(crypto.randomInt(100000, 1000000));
    otpHash = hmac(`${txn}:${devOtp}`);
    console.log('[MOCK OTP]', devOtp);
  } else {
    const r = await faydaCall(process.env.FAYDA_OTP_URL, {
      individualId: fan,
      individualIdType: fan.length === 16 ? 'FAN' : 'FIN',
      otpChannel: ['PHONE'],
      transactionID: txn,
    });
    if (!faydaSendOk(r)) {
      console.error('Fayda send error', r.data);
      return res.status(502).json({ error: 'OTP መላክ አልተቻለም። የፋይዳ ቁጥሩን ያረጋግጡ።' });
    }
  }

  await pool.query(
    `INSERT INTO otp_requests (txn_id, fan_hash, otp_hash, expires_at)
     VALUES ($1,$2,$3, now() + interval '${OTP_TTL_MIN} minutes')`,
    [txn, fh, otpHash]
  );
  res.json({ txnId: txn, ...(MOCK ? { devOtp } : {}) });
}));

app.post('/api/auth/verify-otp', wrap(async (req, res) => {
  const txnId = String((req.body || {}).txnId || '');
  const fan = normFan((req.body || {}).fan);
  const otp = String((req.body || {}).otp || '').trim();
  if (!txnId || !validFan(fan) || !/^\d{4,8}$/.test(otp)) {
    return res.status(400).json({ error: 'OTP በትክክል ያስገቡ' });
  }

  const { rows } = await pool.query('SELECT * FROM otp_requests WHERE txn_id=$1', [txnId]);
  if (!rows.length) return res.status(400).json({ error: 'ጊዜው አልፏል፣ OTP እንደገና ይጠይቁ' });
  const r = rows[0];

  if (!safeEqual(r.fan_hash, hmac(fan))) return res.status(400).json({ error: 'የተሳሳተ ጥያቄ' });
  if (new Date(r.expires_at) < new Date()) {
    await pool.query('DELETE FROM otp_requests WHERE txn_id=$1', [txnId]);
    return res.status(400).json({ error: 'ጊዜው አልፏል፣ OTP እንደገና ይጠይቁ' });
  }
  if (r.attempts >= MAX_ATTEMPTS) {
    return res.status(429).json({ error: 'ብዙ ጊዜ ሞክረዋል። OTP እንደገና ይጠይቁ።' });
  }

  let ok = false;
  let info = {};
  if (MOCK) {
    ok = safeEqual(r.otp_hash || '', hmac(`${txnId}:${otp}`));
  } else {
    const resp = await faydaCall(process.env.FAYDA_VERIFY_URL, {
      individualId: fan,
      transactionID: txnId,
      otp,
    });
    ok = faydaVerifyOk(resp);
    info = resp.data;
  }

  if (!ok) {
    await pool.query('UPDATE otp_requests SET attempts = attempts + 1 WHERE txn_id=$1', [txnId]);
    return res.status(401).json({ error: 'OTP ትክክል አይደለም' });
  }

  await pool.query('DELETE FROM otp_requests WHERE txn_id=$1', [txnId]);

  // የፋይዳ ቁጥር በግልጽ አይቀመጥም - hash እና የመጨረሻ 4 አሃዝ ብቻ
  const up = await pool.query(
    `INSERT INTO users (fayda_hash, fayda_last4, full_name, last_login)
     VALUES ($1,$2,$3, now())
     ON CONFLICT (fayda_hash) DO UPDATE
       SET last_login = now(),
           full_name = COALESCE(NULLIF(users.full_name, ''), EXCLUDED.full_name)
     RETURNING id`,
    [hmac(fan), fan.slice(-4), pickName(info)]
  );
  setSession(res, 'usr', { uid: up.rows[0].id }, 4);
  res.json({ ok: true });
}));

app.post('/api/auth/logout', (req, res) => {
  res.clearCookie('usr', { path: '/' });
  res.json({ ok: true });
});

// ---------- DASHBOARD ----------
app.get('/api/me', requireUser, wrap(async (req, res) => {
  const u = await pool.query(
    'SELECT id, full_name, fayda_last4, status FROM users WHERE id=$1',
    [req.uid]
  );
  if (!u.rows.length) return res.status(401).json({ error: 'እባክዎ ይግቡ' });
  const sel = await pool.query(
    `SELECT b.id, b.title, b.author FROM user_books x JOIN books b ON b.id = x.book_id
     WHERE x.user_id=$1 ORDER BY b.title`,
    [req.uid]
  );
  const books = await pool.query('SELECT id, title, author FROM books ORDER BY title');
  res.json({ user: u.rows[0], max: MAX_BOOKS, selected: sel.rows, books: books.rows });
}));

app.post('/api/books/submit', requireUser, wrap(async (req, res) => {
  const ids = [...new Set(((req.body || {}).bookIds || []).map(Number).filter(Number.isInteger))];
  const newName = String((req.body || {}).full_name || '').trim().slice(0, 100);
  if (ids.length < 1) return res.status(400).json({ error: 'ቢያንስ አንድ መጽሐፍ ይምረጡ' });
  if (ids.length > MAX_BOOKS) {
    return res.status(400).json({ error: `ከ${MAX_BOOKS} መጽሐፍት በላይ መምረጥ አይቻልም` });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const st = await client.query('SELECT status, full_name FROM users WHERE id=$1 FOR UPDATE', [req.uid]);
    if (!st.rows.length) { await client.query('ROLLBACK'); return res.status(401).json({ error: 'እባክዎ ይግቡ' }); }
    if (st.rows[0].status === 'done') {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'ቀድሞ መርጠው ጨርሰዋል' });
    }
    const finalName = st.rows[0].full_name || newName;
    if (!finalName) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'ሙሉ ስምዎን ያስገቡ' }); }

    const valid = await client.query('SELECT id FROM books WHERE id = ANY($1::int[])', [ids]);
    if (valid.rows.length !== ids.length) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'የተሳሳተ መጽሐፍ' });
    }
    for (const id of ids) {
      await client.query('INSERT INTO user_books (user_id, book_id) VALUES ($1,$2)', [req.uid, id]);
    }
    await client.query(
      `UPDATE users SET status='done', done_at=now(), full_name=$2 WHERE id=$1`,
      [req.uid, finalName]
    );
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}));

// ---------- ADMIN ----------
app.post('/api/admin/login', (req, res) => {
  const { password } = req.body || {};
  if (!password || !safeEqual(password, process.env.ADMIN_PASSWORD || '')) {
    return res.status(401).json({ error: 'Wrong password' });
  }
  setSession(res, 'adm', { role: 'admin' }, 8);
  res.json({ ok: true });
});

app.post('/api/admin/logout', (req, res) => {
  res.clearCookie('adm', { path: '/' });
  res.json({ ok: true });
});

app.get('/api/admin/users', requireAdmin, wrap(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT u.id, u.full_name, u.fayda_last4, u.status, u.created_at, u.done_at,
           COALESCE(string_agg(b.title, ', ' ORDER BY b.title), '') AS books
    FROM users u
    LEFT JOIN user_books x ON x.user_id = u.id
    LEFT JOIN books b ON b.id = x.book_id
    GROUP BY u.id
    ORDER BY u.id DESC`);
  res.json(rows);
}));

app.post('/api/admin/users/:id/reset', requireAdmin, wrap(async (req, res) => {
  await pool.query('DELETE FROM user_books WHERE user_id=$1', [req.params.id]);
  await pool.query(`UPDATE users SET status='verified', done_at=NULL WHERE id=$1`, [req.params.id]);
  res.json({ ok: true });
}));

app.delete('/api/admin/users/:id', requireAdmin, wrap(async (req, res) => {
  await pool.query('DELETE FROM users WHERE id=$1', [req.params.id]);
  res.json({ ok: true });
}));

app.get('/api/admin/books', requireAdmin, wrap(async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM books ORDER BY title');
  res.json(rows);
}));

app.post('/api/admin/books', requireAdmin, wrap(async (req, res) => {
  const title = String((req.body || {}).title || '').trim();
  const author = String((req.body || {}).author || '').trim();
  if (!title) return res.status(400).json({ error: 'የመጽሐፍ ርዕስ ያስፈልጋል' });
  await pool.query('INSERT INTO books (title, author) VALUES ($1,$2)', [title, author]);
  res.json({ ok: true });
}));

app.delete('/api/admin/books/:id', requireAdmin, wrap(async (req, res) => {
  await pool.query('DELETE FROM books WHERE id=$1', [req.params.id]);
  res.json({ ok: true });
}));

module.exports = app;

// ለlocal ሙከራ: node --env-file=.env script.js
if (require.main === module) {
  app.use(express.static(__dirname));
  app.listen(3000, () => console.log('http://localhost:3000'));
}
