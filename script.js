const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const jose = require('jose');
const crypto = require('crypto');
const { Pool } = require('pg');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: false }));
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
const MOCK_OTP = '123456';

// ---------- ሰንጠረዦችን በራስ ፍጠር ----------
let schemaPromise = null;
function ready() {
  if (!schemaPromise) {
    schemaPromise = pool
      .query(`
        CREATE TABLE IF NOT EXISTS users (
          id SERIAL PRIMARY KEY,
          fayda_hash TEXT NOT NULL UNIQUE,
          fayda_last4 TEXT NOT NULL DEFAULT '',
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

function setCookie(res, name, payload, minutes) {
  const token = jwt.sign(payload, SECRET, { expiresIn: `${minutes}m` });
  res.cookie(name, token, {
    httpOnly: true,
    secure: isProd,
    sameSite: 'lax',
    maxAge: minutes * 60 * 1000,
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

// =====================================================================
//  FAYDA (eSignet OIDC)
// =====================================================================
function redirectUri(req) {
  const base =
    (process.env.BASE_URL || '').replace(/\/$/, '') ||
    `${req.headers['x-forwarded-proto'] || 'https'}://${req.headers.host}`;
  return `${base}/api/fayda/callback`;
}

async function getClientKey() {
  if (process.env.FAYDA_PRIVATE_KEY_JWK) {
    const jwk = JSON.parse(Buffer.from(process.env.FAYDA_PRIVATE_KEY_JWK, 'base64').toString('utf8'));
    return { key: await jose.importJWK(jwk, 'RS256'), kid: jwk.kid };
  }
  if (process.env.FAYDA_PRIVATE_KEY) {
    const pem = process.env.FAYDA_PRIVATE_KEY.replace(/\\n/g, '\n');
    return { key: await jose.importPKCS8(pem, 'RS256'), kid: process.env.FAYDA_KEY_ID };
  }
  throw new Error('FAYDA private key is not configured');
}

// private_key_jwt: በPrivate Key የሚፈርመው Backend ላይ ብቻ ነው
async function makeClientAssertion(clientId, tokenUrl) {
  const { key, kid } = await getClientKey();
  return new jose.SignJWT({})
    .setProtectedHeader({ alg: 'RS256', ...(kid ? { kid } : {}) })
    .setIssuer(clientId)
    .setSubject(clientId)
    .setAudience(tokenUrl)
    .setJti(crypto.randomUUID())
    .setIssuedAt()
    .setExpirationTime('5m')
    .sign(key);
}

let jwksSet = null;
function getJwks() {
  if (!process.env.FAYDA_JWKS_URL) return null;
  if (!jwksSet) jwksSet = jose.createRemoteJWKSet(new URL(process.env.FAYDA_JWKS_URL));
  return jwksSet;
}

// userinfo: JWE (የተመሰጠረ) ወይም JWS (የተፈረመ) ወይም ተራ JSON ሊሆን ይችላል
async function parseUserinfo(text) {
  let body = String(text).trim();
  if (body.split('.').length === 5) {
    const { key } = await getClientKey();
    const { plaintext } = await jose.compactDecrypt(body, key);
    body = new TextDecoder().decode(plaintext);
  }
  if (body.split('.').length === 3) {
    const jwks = getJwks();
    if (jwks) {
      const { payload } = await jose.jwtVerify(body, jwks, { algorithms: ['RS256'] });
      return payload;
    }
    console.warn('FAYDA_JWKS_URL አልተቀመጠም - የuserinfo ፊርማ አልተረጋገጠም');
    return jose.decodeJwt(body);
  }
  return JSON.parse(body);
}

function pickName(v) {
  if (!v) return '';
  if (typeof v === 'string') return v.trim();
  if (Array.isArray(v)) {
    const a = v.find((x) => x && x.language === 'en') || v[0];
    return String((a && (a.value || a)) || '').trim();
  }
  if (typeof v === 'object') return String(v.value || '').trim();
  return '';
}

app.get('/api/fayda/login', (req, res) => {
  const st = crypto.randomBytes(16).toString('hex');
  const nonce = crypto.randomBytes(16).toString('hex');
  const cv = crypto.randomBytes(32).toString('base64url');
  setCookie(res, 'fx', { st, nonce, cv }, 10);

  if (MOCK) return res.redirect(`/api/fayda/mock?state=${st}`);

  if (!process.env.FAYDA_CLIENT_ID || !process.env.FAYDA_AUTHORIZE_URL) {
    return res.status(500).send('Fayda is not configured');
  }
  const p = new URLSearchParams({
    response_type: 'code',
    client_id: process.env.FAYDA_CLIENT_ID,
    redirect_uri: redirectUri(req),
    scope: process.env.FAYDA_SCOPE || 'openid profile',
    state: st,
    nonce,
    code_challenge: crypto.createHash('sha256').update(cv).digest('base64url'),
    code_challenge_method: 'S256',
    ui_locales: 'am',
  });
  if (process.env.FAYDA_ACR) p.set('acr_values', process.env.FAYDA_ACR);
  if (process.env.FAYDA_CLAIMS) p.set('claims', process.env.FAYDA_CLAIMS);
  res.redirect(`${process.env.FAYDA_AUTHORIZE_URL}?${p}`);
});

// ---------- የሙከራ (mock) የፋይዳ ገጽ ----------
const mockPage = (state, msg) => `<!doctype html><html lang="am"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Mock Fayda</title>
<style>body{font-family:system-ui,"Noto Sans Ethiopic",sans-serif;background:#eef1f6;display:flex;justify-content:center;padding:30px}
.c{background:#fff;padding:24px;border-radius:12px;max-width:420px;width:100%;box-shadow:0 1px 6px rgba(0,0,0,.1)}
input,button{width:100%;padding:10px;margin:6px 0;font:inherit;border-radius:8px;border:1px solid #c9d1dc}
button{background:#0a7d3b;color:#fff;border:0;cursor:pointer}.e{background:#fde8e8;color:#9b1c1c;padding:8px;border-radius:8px}
.w{background:#fff4d6;padding:8px;border-radius:8px;font-size:13px}</style></head><body><div class="c">
<h2>🪪 Fayda (ሙከራ)</h2><div class="w">ይህ የሙከራ ገጽ ነው፣ እውነተኛ ፋይዳ አይደለም። OTP: <b>${MOCK_OTP}</b></div>
${msg ? `<p class="e">${msg}</p>` : ''}
<form method="POST" action="/api/fayda/mock-submit">
<input type="hidden" name="state" value="${state}">
<input name="fan" inputmode="numeric" placeholder="የፋይዳ ቁጥር (12 ወይም 16 አሃዝ)" required>
<input name="otp" inputmode="numeric" placeholder="OTP" required>
<button>ቀጥል</button></form></div></body></html>`;

app.get('/api/fayda/mock', (req, res) => {
  if (!MOCK) return res.status(404).send('Not found');
  const fx = readSession(req, 'fx');
  if (!fx || !safeEqual(fx.st, String(req.query.state || ''))) return res.redirect('/?err=' + encodeURIComponent('ጊዜው አልፏል'));
  res.send(mockPage(fx.st, ''));
});

app.post('/api/fayda/mock-submit', (req, res) => {
  if (!MOCK) return res.status(404).send('Not found');
  const fx = readSession(req, 'fx');
  const { state, otp } = req.body || {};
  const fan = normFan((req.body || {}).fan);
  if (!fx || !safeEqual(fx.st, String(state || ''))) return res.redirect('/?err=' + encodeURIComponent('ጊዜው አልፏል'));
  if (!validFan(fan)) return res.send(mockPage(fx.st, 'የፋይዳ ቁጥር 12 ወይም 16 አሃዝ መሆን አለበት'));
  if (String(otp || '').trim() !== MOCK_OTP) return res.send(mockPage(fx.st, 'OTP ትክክል አይደለም'));
  res.redirect(`/api/fayda/callback?code=mock.${fan}&state=${fx.st}`);
});

// ---------- callback ----------
app.get('/api/fayda/callback', wrap(async (req, res) => {
  const { code, state, error } = req.query;
  const fail = (m) => res.redirect('/?err=' + encodeURIComponent(m));
  const fx = readSession(req, 'fx');
  res.clearCookie('fx', { path: '/' });

  if (error) return fail('ማረጋገጫው አልተሳካም');
  if (!fx || !state || !code || !safeEqual(fx.st, String(state))) {
    return fail('ጊዜው አልፏል፣ እንደገና ይሞክሩ');
  }

  let info;
  if (MOCK) {
    const c = String(code);
    const fan = c.startsWith('mock.') ? c.slice(5) : '';
    if (!validFan(fan)) return fail('የተሳሳተ ጥያቄ');
    info = { individual_id: fan, name: 'ሙከራ ተማሪ' };
  } else {
    try {
      const clientId = process.env.FAYDA_CLIENT_ID;
      const tokenUrl = process.env.FAYDA_TOKEN_URL;
      const assertion = await makeClientAssertion(clientId, tokenUrl);

      const tokenRes = await fetch(tokenUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: String(code),
          redirect_uri: redirectUri(req),
          client_id: clientId,
          client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
          client_assertion: assertion,
          code_verifier: fx.cv,
        }),
      });
      const tokens = await tokenRes.json().catch(() => ({}));
      if (!tokens.access_token) {
        console.error('Token error', tokenRes.status, tokens.error, tokens.error_description);
        return fail('ከፋይዳ ጋር መገናኘት አልተቻለም');
      }

      const jwks = getJwks();
      if (tokens.id_token && jwks) {
        const { payload } = await jose.jwtVerify(tokens.id_token, jwks, {
          audience: clientId,
          ...(process.env.FAYDA_ISSUER ? { issuer: process.env.FAYDA_ISSUER } : {}),
        });
        if (payload.nonce && payload.nonce !== fx.nonce) return fail('ማረጋገጫው አልተሳካም');
      }

      const uiRes = await fetch(process.env.FAYDA_USERINFO_URL, {
        headers: { Authorization: `Bearer ${tokens.access_token}` },
      });
      const text = await uiRes.text();
      if (!uiRes.ok) {
        console.error('Userinfo error', uiRes.status);
        return fail('የፋይዳ መረጃ ማግኘት አልተቻለም');
      }
      info = await parseUserinfo(text);
    } catch (e) {
      console.error('Fayda flow error', e && e.message);
      return fail('ከፋይዳ ጋር መገናኘት አልተቻለም');
    }
  }

  const idClaim = process.env.FAYDA_ID_CLAIM || 'individual_id';
  const ident = String((info && (info[idClaim] || info.sub)) || '').replace(/[\s-]/g, '');
  if (!ident) return fail('የፋይዳ መለያ አልተገኘም');
  const last4 = /^\d+$/.test(ident) ? ident.slice(-4) : '';
  const name = pickName(info.name) || pickName(info.given_name);

  // የፋይዳ ቁጥር በግልጽ አይቀመጥም - hash እና (ካለ) የመጨረሻ 4 አሃዝ ብቻ
  const up = await pool.query(
    `INSERT INTO users (fayda_hash, fayda_last4, full_name, last_login)
     VALUES ($1,$2,$3, now())
     ON CONFLICT (fayda_hash) DO UPDATE
       SET last_login = now(),
           full_name = COALESCE(NULLIF(users.full_name, ''), EXCLUDED.full_name)
     RETURNING id`,
    [hmac(ident), last4, name]
  );
  setCookie(res, 'usr', { uid: up.rows[0].id }, 240);
  res.redirect('/');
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
  setCookie(res, 'adm', { role: 'admin' }, 480);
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
