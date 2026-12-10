const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');
const crypto = require('crypto');

const app = express();
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: process.env.APP_ORIGIN || 'https://moonup-wgah.onrender.com', methods: ['GET','POST','OPTIONS'], allowedHeaders: ['Content-Type','Authorization'] }));
app.use(express.json({ limit: '32kb' }));
app.use(rateLimit({ windowMs: 60_000, limit: 120, standardHeaders: true, legacyHeaders: false }));

const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
const PORT = process.env.PORT || 3000;
const ADMIN_USER = process.env.ADMIN_USERNAME || 'Owner';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const SESSION_SECRET = process.env.SESSION_SECRET || '';

function safeEqual(a, b) { const x=Buffer.from(String(a)); const y=Buffer.from(String(b)); return x.length===y.length && crypto.timingSafeEqual(x,y); }
function sign(value) {
  return crypto.createHmac('sha256', SESSION_SECRET).update(value).digest('hex');
}
function makeSession() {
  const payload = Buffer.from(JSON.stringify({ sub: ADMIN_USER, exp: Date.now() + 8 * 60 * 60 * 1000 })).toString('base64url');
  return payload + '.' + sign(payload);
}
function requireAdmin(req, res, next) {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, '') || req.cookies?.moonup_admin;
  if (!token || !SESSION_SECRET) return res.status(401).json({ error: 'Требуется вход администратора' });
  const [payload, signature] = token.split('.');
  if (!payload || !signature || !safeEqual(signature, sign(payload))) {
    return res.status(401).json({ error: 'Недействительная сессия' });
  }
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString());
    if (data.sub !== ADMIN_USER || data.exp < Date.now()) throw new Error('expired');
    req.admin = true;
    next();
  } catch { return res.status(401).json({ error: 'Сессия истекла' }); }
}
async function init() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS moonup_players (
      id BIGSERIAL PRIMARY KEY,
      nickname TEXT NOT NULL DEFAULT 'Игрок MoonUP',
      balance BIGINT NOT NULL DEFAULT 2500,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS moonup_withdrawals (
      id BIGSERIAL PRIMARY KEY,
      player_id BIGINT NOT NULL REFERENCES moonup_players(id),
      gift_name TEXT NOT NULL,
      gift_value BIGINT NOT NULL DEFAULT 0,
      recipient TEXT,
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
      admin_note TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE moonup_withdrawals ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'nft';
    ALTER TABLE moonup_withdrawals ADD COLUMN IF NOT EXISTS amount BIGINT NOT NULL DEFAULT 0;
    CREATE TABLE IF NOT EXISTS moonup_admin_audit (
      id BIGSERIAL PRIMARY KEY,
      action TEXT NOT NULL,
      player_id BIGINT,
      details JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}
app.get('/health', async (_req, res) => {
  try { await pool.query('SELECT 1'); res.json({ ok: true, service: 'moonup-api' }); }
  catch { res.status(503).json({ ok: false }); }
});
app.post('/api/admin/login', (req, res) => {
  const { username, password } = req.body || {};
  if (!ADMIN_PASSWORD || username !== ADMIN_USER || typeof password !== 'string' ||
      !safeEqual(password, ADMIN_PASSWORD)) {
    return res.status(401).json({ error: 'Неверный логин или пароль' });
  }
  res.json({ token: makeSession(), expiresIn: 28800 });
});
app.get('/api/admin/withdrawals', requireAdmin, async (req, res) => {
  const status = ['pending','approved','rejected'].includes(req.query.status) ? req.query.status : null;
  const result = await pool.query(
    `SELECT w.*, p.nickname FROM moonup_withdrawals w JOIN moonup_players p ON p.id=w.player_id
     WHERE ($1::text IS NULL OR w.status=$1) ORDER BY w.created_at DESC LIMIT 200`, [status]);
  res.json({ requests: result.rows });
});
app.post('/api/admin/withdrawals/:id/status', requireAdmin, async (req, res) => {
  const { status, note } = req.body || {};
  if (!['approved','rejected'].includes(status)) return res.status(400).json({ error: 'Недопустимый статус' });
  const result = await pool.query(
    'UPDATE moonup_withdrawals SET status=$1, admin_note=$2, updated_at=NOW() WHERE id=$3 AND status=\'pending\' RETURNING *',
    [status, String(note || '').slice(0,1000), req.params.id]);
  if (!result.rowCount) return res.status(404).json({ error: 'Заявка не найдена или уже обработана' });
  await pool.query('INSERT INTO moonup_admin_audit(action,player_id,details) VALUES($1,$2,$3)',
    ['withdrawal_'+status, result.rows[0].player_id, JSON.stringify({ withdrawalId: result.rows[0].id, note: note || '' })]);
  res.json({ request: result.rows[0] });
});
app.post('/api/admin/players', requireAdmin, async (req, res) => {
  const nickname = String(req.body?.nickname || '').trim().slice(0,80);
  if (!nickname) return res.status(400).json({ error: 'Укажи ник игрока' });
  const existing = await pool.query(
    'SELECT id,nickname,balance,created_at FROM moonup_players WHERE LOWER(nickname)=LOWER($1) ORDER BY id DESC LIMIT 1',
    [nickname]
  );
  const result = existing.rowCount ? existing : await pool.query(
    'INSERT INTO moonup_players(nickname,balance) VALUES($1,0) RETURNING id,nickname,balance,created_at',
    [nickname]
  );
  await pool.query('INSERT INTO moonup_admin_audit(action,player_id,details) VALUES($1,$2,$3)',
    ['player_created', result.rows[0].id, JSON.stringify({ nickname })]);
  res.status(201).json({ player: result.rows[0] });
});
app.get('/api/player/balance', async (req, res) => {
  const nickname = String(req.query.nickname || '').trim().slice(0,80);
  if (nickname.length < 2) return res.status(400).json({ error: 'Укажи ник' });
  const result = await pool.query(
    'SELECT id,nickname,balance FROM moonup_players WHERE LOWER(nickname)=LOWER($1) ORDER BY id DESC LIMIT 1',
    [nickname]
  );
  if (!result.rowCount) return res.status(404).json({ error: 'Игрок с таким ником не зарегистрирован в системе баланса' });
  res.json({ player: result.rows[0] });
});
app.get('/api/admin/players', requireAdmin, async (_req, res) => {
  const result = await pool.query('SELECT id,nickname,balance,created_at FROM moonup_players ORDER BY id DESC LIMIT 300');
  res.json({ players: result.rows });
});
app.post('/api/admin/balance', requireAdmin, async (req, res) => {
  const { playerId, amount, mode } = req.body || {};
  const delta = Number(amount);
  if (!Number.isSafeInteger(delta) || delta === 0 || Math.abs(delta) > 100000000 || !['add','set'].includes(mode)) {
    return res.status(400).json({ error: 'Проверь сумму и действие' });
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const found = await client.query('SELECT id,balance FROM moonup_players WHERE id=$1 FOR UPDATE', [playerId]);
    if (!found.rowCount) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Игрок не найден' }); }
    const balance = mode === 'set' ? delta : Number(found.rows[0].balance) + delta;
    if (balance < 0) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Баланс не может быть отрицательным' }); }
    const updated = await client.query('UPDATE moonup_players SET balance=$1,updated_at=NOW() WHERE id=$2 RETURNING id,nickname,balance', [balance, playerId]);
    await client.query('INSERT INTO moonup_admin_audit(action,player_id,details) VALUES($1,$2,$3)', ['balance_'+mode, playerId, JSON.stringify({ amount: delta, balance })]);
    await client.query('COMMIT');
    res.json({ player: updated.rows[0] });
  } catch (e) { await client.query('ROLLBACK'); throw e; }
  finally { client.release(); }
});
const withdrawalLimiter = rateLimit({ windowMs: 15 * 60_000, limit: 5, standardHeaders: true, legacyHeaders: false });
app.post('/api/withdrawals', withdrawalLimiter, async (req, res) => {
 const {kind,amount,giftName,giftValue,recipient,nickname}=req.body||{};
 const name=String(giftName||'').trim(),to=String(recipient||'').trim(),playerName=String(nickname||'Игрок MoonUP').trim().slice(0,80)||'Игрок MoonUP',n=Number(amount);
 if(!['stars','nft'].includes(kind)||!name||name.length>120||!to||to.length>160||/[<>]/.test(to)||(kind==='stars'&&(!Number.isSafeInteger(n)||n<1||n>100000000)))return res.status(400).json({error:'Некорректная заявка'});
 const client=await pool.connect();
 try{await client.query('BEGIN');const player=await client.query('INSERT INTO moonup_players(nickname,balance) VALUES($1,0) RETURNING id',[playerName]);
 const result=await client.query('INSERT INTO moonup_withdrawals(player_id,kind,amount,gift_name,gift_value,recipient) VALUES($1,$2,$3,$4,$5,$6) RETURNING id,status,created_at',[player.rows[0].id,kind,kind==='stars'?n:0,name,Math.max(0,Math.min(100000000,Number(giftValue)||0)),to]);
 await client.query('COMMIT');res.status(201).json({request:result.rows[0]});
 }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
});

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: 'Внутренняя ошибка сервера' });
});
init().then(() => app.listen(PORT, () => console.log('MoonUP API listening on', PORT)))
  .catch(err => { console.error('Database initialization failed', err); process.exit(1); });
