import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import pg from 'pg';

const { Pool } = pg;
const required = ['DATABASE_URL', 'JWT_SECRET'];
for (const key of required) {
  if (!process.env[key]) {
    console.error(`Missing environment variable: ${key}`);
    process.exit(1);
  }
}
if (process.env.JWT_SECRET.length < 32) {
  console.error('JWT_SECRET must be at least 32 characters.');
  process.exit(1);
}

const app = express();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === 'true' ? { rejectUnauthorized: false } : undefined
});

app.set('trust proxy', 1);
app.use(helmet());
app.use(cors({
  origin: process.env.FRONTEND_ORIGIN || true,
  credentials: true
}));
app.use(express.json({ limit: '30kb' }));
app.use(cookieParser());
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, limit: 30 }));

const cookieOptions = {
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'lax',
  maxAge: 7 * 24 * 60 * 60 * 1000,
  path: '/'
};

function createToken(user) {
  return jwt.sign(
    { sub: String(user.id), role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: '7d' }
  );
}

async function auth(req, res, next) {
  try {
    const token = req.cookies.academy_token;
    if (!token) return res.status(401).json({ error: 'سجل الدخول أولاً.' });
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    const result = await pool.query(
      'SELECT id, full_name, email, stage, role, created_at FROM users WHERE id = $1',
      [payload.sub]
    );
    if (!result.rowCount) return res.status(401).json({ error: 'الحساب غير موجود.' });
    req.user = result.rows[0];
    next();
  } catch {
    res.status(401).json({ error: 'انتهت الجلسة، سجل الدخول مرة أخرى.' });
  }
}

function adminOnly(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'هذه الصفحة للإدارة فقط.' });
  next();
}

app.get('/api/health', (_req, res) => res.json({ status: 'ok', service: 'YOUSSEF ACADEMY API' }));

app.post('/api/auth/register', async (req, res) => {
  try {
    const { fullName, email, password, stage } = req.body || {};
    if (!fullName || !email || !password || !stage)
      return res.status(400).json({ error: 'أكمل الاسم والبريد وكلمة المرور والمرحلة.' });
    if (String(fullName).trim().length < 2 || String(fullName).length > 100)
      return res.status(400).json({ error: 'الاسم غير صالح.' });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email)))
      return res.status(400).json({ error: 'البريد الإلكتروني غير صالح.' });
    if (String(password).length < 10)
      return res.status(400).json({ error: 'كلمة المرور يجب ألا تقل عن 10 أحرف.' });
    const allowedStages = ['إعدادي', 'أولى ثانوي', 'ثانية ثانوي', 'ثالثة ثانوي', 'أخرى'];
    if (!allowedStages.includes(stage))
      return res.status(400).json({ error: 'المرحلة غير صحيحة.' });

    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      `INSERT INTO users (full_name, email, password_hash, stage)
       VALUES ($1, LOWER($2), $3, $4)
       RETURNING id, full_name, email, stage, role, created_at`,
      [String(fullName).trim(), String(email).trim(), hash, stage]
    );
    const user = result.rows[0];
    res.cookie('academy_token', createToken(user), cookieOptions);
    res.status(201).json({ message: 'تم إنشاء الحساب.', user });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'هذا البريد مسجل بالفعل.' });
    console.error(err);
    res.status(500).json({ error: 'حدث خطأ في الخادم.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) return res.status(400).json({ error: 'أدخل البريد وكلمة المرور.' });
    const result = await pool.query(
      `SELECT id, full_name, email, password_hash, stage, role, created_at
       FROM users WHERE email = LOWER($1)`,
      [String(email).trim()]
    );
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(String(password), user.password_hash)))
      return res.status(401).json({ error: 'بيانات الدخول غير صحيحة.' });
    delete user.password_hash;
    res.cookie('academy_token', createToken(user), cookieOptions);
    res.json({ message: 'تم تسجيل الدخول.', user });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'حدث خطأ في الخادم.' });
  }
});

app.post('/api/auth/logout', (_req, res) => {
  res.clearCookie('academy_token', { ...cookieOptions, maxAge: undefined });
  res.json({ message: 'تم تسجيل الخروج.' });
});

app.get('/api/auth/me', auth, (req, res) => res.json({ user: req.user }));

app.get('/api/admin/users', auth, adminOnly, async (_req, res) => {
  const result = await pool.query(
    'SELECT id, full_name, email, stage, role, created_at FROM users ORDER BY created_at DESC'
  );
  res.json({ users: result.rows });
});

app.delete('/api/admin/users/:id', auth, adminOnly, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: 'معرّف غير صالح.' });
  if (id === req.user.id) return res.status(400).json({ error: 'لا يمكنك حذف حسابك أثناء استخدامه.' });
  const result = await pool.query('DELETE FROM users WHERE id = $1 AND role <> $2 RETURNING id', [id, 'admin']);
  if (!result.rowCount) return res.status(404).json({ error: 'الطالب غير موجود.' });
  res.json({ message: 'تم حذف حساب الطالب.' });
});

app.use(express.static('public'));
app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: 'حدث خطأ غير متوقع.' });
});

const port = Number(process.env.PORT || 3000);
app.listen(port, () => console.log(`YOUSSEF ACADEMY running on port ${port}`));
