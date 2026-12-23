CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY,
  full_name VARCHAR(100) NOT NULL,
  email VARCHAR(254) NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  stage VARCHAR(40) NOT NULL,
  role VARCHAR(20) NOT NULL DEFAULT 'student' CHECK (role IN ('student', 'admin')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS users_created_at_idx ON users (created_at DESC);

-- بعد إنشاء حسابك كطالب، غيّر بريده إلى بريدك الحقيقي في الأمر التالي:
-- UPDATE users SET role = 'admin' WHERE email = 'YOUR_EMAIL@example.com';
-- لا تضع هذا الأمر في صفحة الموقع ولا تسمح للطالب باختيار role أثناء التسجيل.
