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
const BASE_URL = (process.env.BASE_URL || '').replace(/\/$/, '');
const MAX_BOOKS = parseInt(process.env.MAX_BOOKS || '5', 10);
const MOCK = process.env.FAYDA_MOCK === 'true';
const REDIRECT_URI = `${BASE_URL}/api/fayda/callback`;
const isProd = process.env.NODE_ENV === 'production' || !!process.env.VERCEL;

// ---------- ሰንጠረዦችን በራስ ፍጠር ----------
let schemaPromise = null;
function ready() {
  if (!schemaPromise) {
    schemaPromise = pool
      .query(`
        CREATE TABLE IF NOT EXISTS students (
          id SERIAL PRIMARY KEY,
          full_name TEXT NOT NULL,
          fayda_number TEXT NOT NULL UNIQUE,
          status TEXT NOT NULL DEFAULT 'pending',
          verified_at TIMESTAMPTZ,
          done_at TIMESTAMPTZ,
          created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        );
        CREATE TABLE IF NOT EXISTS books (
          id SERIAL PRIMARY KEY,
          title TEXT NOT NULL,
          author TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS selections (
          student_id INT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
          book_id INT NOT NULL REFERENCES books(id) ON DELETE CASCADE,
          PRIMARY KEY (student_id, book_id)
        );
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

function requireStudent(req, res, next) {
  const s = readSession(req, 'stu');
  if (!s || !s.sid) return res.status(401).json({ error: 'Please verify with Fayda first' });
  req.sid = s.sid;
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

app.get('/api/admin/students', requireAdmin, wrap(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT s.id, s.full_name, s.fayda_number, s.status, s.verified_at, s.done_at,
           COALESCE(string_agg(b.title, ', ' ORDER BY b.title), '') AS books
    FROM students s
    LEFT JOIN selections x ON x.student_id = s.id
    LEFT JOIN books b ON b.id = x.book_id
    GROUP BY s.id
    ORDER BY s.id DESC`);
  res.json(rows);
}));

app.post('/api/admin/students', requireAdmin, wrap(async (req, res) => {
  const full_name = String((req.body || {}).full_name || '').trim();
  const fayda = String((req.body || {}).fayda_number || '').replace(/\s|-/g, '');
  if (!full_name) return res.status(400).json({ error: 'ስም ያስፈልጋል' });
  if (!/^\d{12}$|^\d{16}$/.test(fayda)) {
    return res.status(400).json({ error: 'የፋይዳ ቁጥር 12 (FIN) ወይም 16 (FAN) አሃዝ መሆን አለበት' });
  }
  try {
    const { rows } = await pool.query(
      'INSERT INTO students (full_name, fayda_number) VALUES ($1,$2) RETURNING id',
      [full_name, fayda]
    );
    res.json({ ok: true, id: rows[0].id });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'ይህ የፋይዳ ቁጥር ተመዝግቧል' });
    throw e;
  }
}));

app.delete('/api/admin/students/:id', requireAdmin, wrap(async (req, res) => {
  await pool.query('DELETE FROM students WHERE id=$1', [req.params.id]);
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

// ---------- STUDENT: start ----------
app.post('/api/student/start', wrap(async (req, res) => {
  const fayda = String((req.body || {}).fayda_number || '').replace(/\s|-/g, '');
  const { rows } = await pool.query('SELECT id FROM students WHERE fayda_number=$1', [fayda]);
  if (!rows.length) return res.status(404).json({ error: 'ይህ የፋይዳ ቁጥር አልተመዘገበም። Adminን ያነጋግሩ።' });
  const s = jwt.sign({ sid: rows[0].id, n: crypto.randomUUID() }, SECRET, { expiresIn: '10m' });
  res.json({ url: `/api/fayda/login?s=${encodeURIComponent(s)}` });
}));

// ---------- FAYDA ----------
app.get('/api/fayda/login', (req, res) => {
  const state = String(req.query.s || '');
  try {
    jwt.verify(state, SECRET);
  } catch {
    return res.status(400).send('Invalid or expired request');
  }
  if (MOCK) {
    return res.redirect(`/api/fayda/callback?code=mock&state=${encodeURIComponent(state)}`);
  }
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: process.env.FAYDA_CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    scope: process.env.FAYDA_SCOPE || 'openid profile',
    state,
    nonce: crypto.randomUUID(),
    ui_locales: 'am',
  });
  if (process.env.FAYDA_ACR) params.set('acr_values', process.env.FAYDA_ACR);
  res.redirect(`${process.env.FAYDA_AUTHORIZE_URL}?${params}`);
});

app.get('/api/fayda/callback', wrap(async (req, res) => {
  const { code, state, error } = req.query;
  const fail = (msg) => res.redirect(`/?err=${encodeURIComponent(msg)}`);
  if (error) return fail('ማረጋገጫው አልተሳካም');

  let st;
  try {
    st = jwt.verify(String(state || ''), SECRET);
  } catch {
    return fail('ጊዜው አልፏል፣ እንደገና ይሞክሩ');
  }

  const { rows } = await pool.query('SELECT * FROM students WHERE id=$1', [st.sid]);
  if (!rows.length) return fail('ተማሪ አልተገኘም');
  const student = rows[0];

  let info;
  if (MOCK) {
    info = { individual_id: student.fayda_number };
  } else {
    const clientId = process.env.FAYDA_CLIENT_ID;
    const tokenUrl = process.env.FAYDA_TOKEN_URL;

    // private_key_jwt - Private Key Backend ላይ ብቻ ይቀመጣል
    const assertion = jwt.sign({}, getPrivateKey(), {
      algorithm: 'RS256',
      issuer: clientId,
      subject: clientId,
      audience: tokenUrl,
      expiresIn: '5m',
      jwtid: crypto.randomUUID(),
    });

    const tokenRes = await fetch(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: String(code),
        redirect_uri: REDIRECT_URI,
        client_id: clientId,
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: assertion,
      }),
    });
    const tokens = await tokenRes.json().catch(() => ({}));
    if (!tokens.access_token) {
      console.error('Token error', tokens);
      return fail('ከፋይዳ ጋር መገናኘት አልተቻለም');
    }

    const uiRes = await fetch(process.env.FAYDA_USERINFO_URL, {
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    const text = await uiRes.text();
    try {
      info = text.split('.').length === 3 ? jwt.decode(text) : JSON.parse(text);
    } catch {
      return fail('የፋይዳ መረጃ ማንበብ አልተቻለም');
    }
  }

  const claim = process.env.FAYDA_MATCH_CLAIM;
  if (claim) {
    const got = String((info && info[claim]) || '').replace(/\s|-/g, '');
    if (got !== student.fayda_number) {
      return fail('የፋይዳ ቁጥሩ ከተመዘገበው ጋር አይመሳሰልም');
    }
  }

  await pool.query(
    `UPDATE students
     SET verified_at = now(),
         status = CASE WHEN status = 'done' THEN 'done' ELSE 'verified' END
     WHERE id = $1`,
    [student.id]
  );
  setSession(res, 'stu', { sid: student.id }, 2);
  res.redirect('/?view=books');
}));

// ---------- STUDENT: books ----------
app.get('/api/student/me', requireStudent, wrap(async (req, res) => {
  const { rows } = await pool.query('SELECT full_name, status FROM students WHERE id=$1', [req.sid]);
  if (!rows.length) return res.status(404).json({ error: 'Not found' });
  const sel = await pool.query(
    `SELECT b.id, b.title, b.author FROM selections x JOIN books b ON b.id=x.book_id
     WHERE x.student_id=$1 ORDER BY b.title`, [req.sid]);
  res.json({ ...rows[0], max: MAX_BOOKS, selected: sel.rows });
}));

app.get('/api/books', requireStudent, wrap(async (req, res) => {
  const { rows } = await pool.query('SELECT id, title, author FROM books ORDER BY title');
  res.json(rows);
}));

app.post('/api/student/submit', requireStudent, wrap(async (req, res) => {
  const ids = [...new Set(((req.body || {}).bookIds || []).map(Number).filter(Number.isInteger))];
  if (ids.length < 1) return res.status(400).json({ error: 'ቢያንስ አንድ መጽሐፍ ይምረጡ' });
  if (ids.length > MAX_BOOKS) return res.status(400).json({ error: `ከ${MAX_BOOKS} መጽሐፍት በላይ መምረጥ አይቻልም` });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const st = await client.query('SELECT status FROM students WHERE id=$1 FOR UPDATE', [req.sid]);
    if (!st.rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Not found' }); }
    if (st.rows[0].status === 'done') { await client.query('ROLLBACK'); return res.status(409).json({ error: 'ቀድሞ መርጠው ጨርሰዋል' }); }
    if (st.rows[0].status !== 'verified') { await client.query('ROLLBACK'); return res.status(403).json({ error: 'አልተረጋገጡም' }); }

    const valid = await client.query('SELECT id FROM books WHERE id = ANY($1::int[])', [ids]);
    if (valid.rows.length !== ids.length) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'የተሳሳተ መጽሐፍ' }); }

    for (const id of ids) {
      await client.query('INSERT INTO selections (student_id, book_id) VALUES ($1,$2)', [req.sid, id]);
    }
    await client.query(`UPDATE students SET status='done', done_at=now() WHERE id=$1`, [req.sid]);
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}));

app.post('/api/student/logout', (req, res) => {
  res.clearCookie('stu', { path: '/' });
  res.json({ ok: true });
});

module.exports = app;

// ለlocal ሙከራ: node --env-file=.env script.js
if (require.main === module) {
  app.use(express.static(__dirname));
  app.listen(3000, () => console.log('http://localhost:3000'));
}
