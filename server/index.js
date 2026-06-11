const express = require('express');
const nodemailer = require('nodemailer');
const cors = require('cors');
const crypto = require('crypto');
require('dotenv').config();

const app = express();
app.use(express.json());
app.use(cors());

// ─── Multi-account store ──────────────────────────────────────────────────────
// Format: { email: { passwordHash, createdAt } }
const accounts = new Map();

// Hash password with SHA-256 (for demo; use bcrypt in production)
function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

// ─── OTP store ────────────────────────────────────────────────────────────────
const otpStore = new Map();
const OTP_EXPIRY_MS = 2 * 60 * 1000;
const MAX_ATTEMPTS = 3;

// ─── Email transporter ────────────────────────────────────────────────────────
// Creates a fresh connection each time — prevents stale pool errors on resend
function createTransporter() {
  return nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 465,
    secure: true,
    auth: {
      user: process.env.EMAIL_USER,
      pass: process.env.EMAIL_PASS,
    },
    tls: { rejectUnauthorized: false },
    connectionTimeout: 10000,
    greetingTimeout: 10000,
    socketTimeout: 15000,
  });
}

// Warm up connection on startup to catch credential errors early
createTransporter().verify(err => {
  if (err) console.warn('[SMTP] Could not verify connection:', err.message);
  else console.log('[SMTP] Connection ready ✅');
});

// Send email with 1 automatic retry on failure
async function sendMail(options) {
  let lastErr;
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const t = createTransporter();
      await t.sendMail(options);
      return; // success
    } catch (err) {
      lastErr = err;
      console.warn(`[SMTP] Attempt ${attempt} failed:`, err.message);
      if (attempt < 2) await new Promise(r => setTimeout(r, 1000)); // wait 1s before retry
    }
  }
  throw lastErr; // both attempts failed
}

// ─── OTP email HTML ───────────────────────────────────────────────────────────
function buildEmailHTML(otp) {
  return `
  <!DOCTYPE html>
  <html>
  <head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"></head>
  <body style="margin:0;padding:0;background:#f4f4f4;font-family:Arial,sans-serif;">
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f4;padding:40px 0;">
      <tr><td align="center">
        <table width="480" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:12px;overflow:hidden;border:1px solid #e0e0e0;">
          <tr>
            <td style="background:#185FA5;padding:28px 32px;text-align:center;">
              <h1 style="color:#ffffff;margin:0;font-size:22px;font-weight:600;">🔐 SecurePass</h1>
              <p style="color:#B5D4F4;margin:6px 0 0;font-size:13px;">Two-Factor Authentication</p>
            </td>
          </tr>
          <tr>
            <td style="padding:32px;">
              <p style="color:#333;font-size:15px;margin:0 0 8px;">Hello,</p>
              <p style="color:#555;font-size:14px;line-height:1.6;margin:0 0 28px;">
                Your one-time verification code is below. It expires in <strong>2 minutes</strong>.
                Do not share this code with anyone.
              </p>
              <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:28px;">
                <tr><td align="center">
                  <table cellpadding="0" cellspacing="8"><tr>
                    ${otp.split('').map(d => `
                      <td style="width:52px;height:60px;background:#E6F1FB;border:2px solid #185FA5;
                                 border-radius:8px;text-align:center;vertical-align:middle;">
                        <span style="font-size:26px;font-weight:700;color:#0C447C;font-family:Courier New,monospace;">${d}</span>
                      </td>`).join('')}
                  </tr></table>
                </td></tr>
              </table>
              <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:24px;">
                <tr>
                  <td style="background:#FFF8E1;border-left:4px solid #BA7517;border-radius:0 8px 8px 0;padding:12px 16px;">
                    <p style="margin:0;font-size:13px;color:#633806;">
                      ⏱ This code expires at <strong>${new Date(Date.now() + OTP_EXPIRY_MS).toLocaleTimeString()}</strong>
                    </p>
                  </td>
                </tr>
              </table>
              <p style="color:#888;font-size:12px;line-height:1.6;margin:0;">
                If you didn't request this code, you can safely ignore this email.
              </p>
            </td>
          </tr>
          <tr>
            <td style="background:#f9f9f9;border-top:1px solid #eee;padding:18px 32px;text-align:center;">
              <p style="color:#aaa;font-size:11px;margin:0;">SecurePass · Two-Factor Authentication System</p>
            </td>
          </tr>
        </table>
      </td></tr>
    </table>
  </body>
  </html>`;
}

// ─── ROUTE: Register account ──────────────────────────────────────────────────
app.post('/api/register', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ success: false, message: 'Email and password required.' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ success: false, message: 'Invalid email address.' });
  if (password.length < 6) return res.status(400).json({ success: false, message: 'Password must be at least 6 characters.' });
  if (accounts.has(email)) return res.status(409).json({ success: false, message: 'An account with this email already exists.' });

  accounts.set(email, { passwordHash: hashPassword(password), createdAt: new Date().toISOString() });
  console.log(`[REGISTERED] ${email}`);
  res.json({ success: true, message: 'Account created successfully.' });
});

// ─── ROUTE: Login (validate credentials then send OTP) ───────────────────────
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ success: false, message: 'Email and password required.' });

  const account = accounts.get(email);
  if (!account) return res.status(401).json({ success: false, message: 'No account found with this email.' });
  if (account.passwordHash !== hashPassword(password)) return res.status(401).json({ success: false, message: 'Incorrect password.' });

  // Credentials valid — send OTP
  const otp = String(crypto.randomInt(100000, 999999));
  otpStore.set(email, { otp, expiresAt: Date.now() + OTP_EXPIRY_MS, attempts: 0 });

  try {
    await sendMail({
      from: `"SecurePass 🔐" <${process.env.EMAIL_USER}>`,
      to: email,
      subject: `${otp} is your SecurePass verification code`,
      html: buildEmailHTML(otp),
      text: `Your SecurePass OTP is: ${otp}. Expires in 2 minutes.`,
    });
    console.log(`[OTP SENT] ${email} → ${otp}`);
    res.json({ success: true, message: 'OTP sent to your email.' });
  } catch (err) {
    console.error('[EMAIL ERROR]', err.message);
    res.status(500).json({ success: false, message: 'Failed to send email. Check server credentials.' });
  }
});

// ─── ROUTE: Verify OTP ────────────────────────────────────────────────────────
app.post('/api/verify-otp', (req, res) => {
  const { email, otp } = req.body;
  if (!email || !otp) return res.status(400).json({ success: false, message: 'Email and OTP are required.' });

  const record = otpStore.get(email);
  if (!record) return res.status(400).json({ success: false, message: 'No OTP found. Please login again.' });
  if (Date.now() > record.expiresAt) { otpStore.delete(email); return res.status(400).json({ success: false, message: 'OTP has expired. Please login again.' }); }
  if (record.attempts >= MAX_ATTEMPTS) { otpStore.delete(email); return res.status(429).json({ success: false, message: 'Too many attempts. Please login again.' }); }
  if (otp !== record.otp) {
    record.attempts++;
    const remaining = MAX_ATTEMPTS - record.attempts;
    return res.status(401).json({ success: false, message: `Incorrect code. ${remaining} attempt${remaining !== 1 ? 's' : ''} remaining.` });
  }

  otpStore.delete(email);
  const account = accounts.get(email);
  console.log(`[VERIFIED] ${email}`);
  res.json({ success: true, message: 'Identity verified.', user: { email, createdAt: account.createdAt } });
});

// ─── ROUTE: Health check ──────────────────────────────────────────────────────
app.get('/api/health', (_, res) => res.json({ status: 'ok', accounts: accounts.size, time: new Date().toISOString() }));

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => console.log(`✅ SecurePass server running on http://localhost:${PORT}`));
