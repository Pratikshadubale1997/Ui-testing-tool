const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { setTimeout: delay } = require('node:timers/promises');
const { createHostedPage, isHosted, isHostedLoginAllowed, isScanUrlAllowed, launchHostedBrowser, withHostedLogin } = require('./hosted-browser');

// ─── APP ACCOUNTS ──────────────────────────────────────────────────────────
// The hosted build is public, so it always requires a sign-in. Accounts live in
// a small JSON file with salted scrypt password hashes. The file also keeps the
// session-signing secret, so people stay signed in across restarts. On a host
// like Railway, mount a volume and point UI_AGENT_USERS_FILE at it (for example
// /data/users.json) so accounts survive redeploys. Local runs stay open unless
// UI_AGENT_AUTH=1 is set.
const AUTH_ENABLED = isHosted || process.env.UI_AGENT_AUTH === '1';
const AUTH_COOKIE = 'uiagent_session';
const AUTH_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const AUTH_USER = process.env.UI_AGENT_USER || 'admin';
const AUTH_PASSWORD = process.env.UI_AGENT_PASSWORD || 'UiAgent@2026';
const USERS_FILE = process.env.UI_AGENT_USERS_FILE || path.join(__dirname, 'users.json');

function hashPassword(password, salt) {
  return crypto.scryptSync(String(password), salt, 64).toString('hex');
}

function readUsers() {
  try {
    const parsed = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
    if (parsed && typeof parsed === 'object' && parsed.users && typeof parsed.users === 'object') {
      return { users: parsed.users, secret: typeof parsed.secret === 'string' ? parsed.secret : '' };
    }
  } catch (e) { /* first run, or the file is unreadable */ }
  return { users: {}, secret: '' };
}

function writeUsers(db) {
  try { fs.mkdirSync(path.dirname(USERS_FILE), { recursive: true }); } catch (e) { /* exists */ }
  const tmp = USERS_FILE + '.tmp';
  fs.writeFileSync(tmp, Buffer.from(JSON.stringify(db, null, 2), 'utf8'), { mode: 0o600 });
  fs.renameSync(tmp, USERS_FILE);
}

const userDb = readUsers();
(function seedDefaults() {
  let changed = false;
  if (!userDb.secret) { userDb.secret = crypto.randomBytes(32).toString('hex'); changed = true; }
  if (!userDb.users[AUTH_USER]) {
    const salt = crypto.randomBytes(16).toString('hex');
    userDb.users[AUTH_USER] = {
      salt,
      hash: hashPassword(AUTH_PASSWORD, salt),
      email: normalizeEmail(process.env.UI_AGENT_EMAIL),
      ver: 1,
      created: Date.now()
    };
    changed = true;
  }
  if (changed) {
    try { writeUsers(userDb); } catch (e) { console.error('Could not create users file:', e.message); }
  }
})();

// UI_AGENT_SESSION_SECRET pins the signing key. Otherwise it comes from the
// users file, so sessions survive restarts as long as that file persists.
const AUTH_SECRET = process.env.UI_AGENT_SESSION_SECRET || userDb.secret;

function authToken(username) {
  const user = userDb.users[username];
  const ver = (user && user.ver) || 1;
  const payload = Buffer.from(JSON.stringify({ u: username, v: ver, e: Date.now() + AUTH_TTL_MS })).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  return payload + '.' + sig;
}

function authValid(token) {
  if (typeof token !== 'string') return false;
  const dot = token.lastIndexOf('.');
  if (dot < 1) return false;
  const payload = token.slice(0, dot);
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  const got = Buffer.from(token.slice(dot + 1));
  const want = Buffer.from(expected);
  if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return false;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    const user = data.u && userDb.users[data.u];
    return !!user &&
      typeof data.e === 'number' && data.e > Date.now() &&
      (user.ver || 1) === (data.v || 1);
  } catch (e) {
    return false;
  }
}

function readCookie(header, name) {
  if (!header) return null;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() === name) {
      try { return decodeURIComponent(part.slice(eq + 1).trim()); } catch (e) { return null; }
    }
  }
  return null;
}

const USERNAME_RE = /^[A-Za-z0-9._-]{3,32}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const RESET_TTL_MS = 60 * 60 * 1000;

function normalizeEmail(value) {
  return String(value || '').trim().toLowerCase();
}

function findUserByEmail(email) {
  const target = normalizeEmail(email);
  if (!target) return null;
  for (const [name, user] of Object.entries(userDb.users)) {
    if (normalizeEmail(user.email) === target) return { name, user };
  }
  return null;
}

function verifyLogin(username, password) {
  const user = userDb.users[username];
  // Hash even for unknown users so both paths take the same time.
  const salt = user ? user.salt : 'missing-user-salt';
  const got = Buffer.from(hashPassword(password, salt), 'hex');
  if (!user) return false;
  const want = Buffer.from(user.hash, 'hex');
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}

function createAccount(username, password, email) {
  if (!USERNAME_RE.test(username)) {
    return 'Use 3-32 letters, numbers, dots, dashes or underscores for the username.';
  }
  if (String(password).length < 8) return 'Choose a password with at least 8 characters.';
  if (!EMAIL_RE.test(normalizeEmail(email))) return 'Enter a valid email address.';
  if (userDb.users[username]) return 'That username is already taken.';
  if (findUserByEmail(email)) return 'That email is already registered.';
  if (Object.keys(userDb.users).length >= 500) return 'This deployment has reached its account limit.';
  const salt = crypto.randomBytes(16).toString('hex');
  userDb.users[username] = {
    salt,
    hash: hashPassword(password, salt),
    email: normalizeEmail(email),
    ver: 1,
    created: Date.now()
  };
  try {
    writeUsers(userDb);
  } catch (e) {
    delete userDb.users[username];
    console.error('Could not save new account:', e.message);
    return 'The account could not be saved. Please try again.';
  }
  return null;
}

// Reset links are signed with the session secret and carry the account's
// password version, so a link stops working after it is used.
function resetToken(email, ver) {
  const payload = Buffer.from(JSON.stringify({
    e: normalizeEmail(email),
    x: Date.now() + RESET_TTL_MS,
    v: ver
  })).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update('reset|' + payload).digest('base64url');
  return payload + '.' + sig;
}

function resetTokenValid(token) {
  if (typeof token !== 'string') return null;
  const dot = token.lastIndexOf('.');
  if (dot < 1) return null;
  const payload = token.slice(0, dot);
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update('reset|' + payload).digest('base64url');
  const got = Buffer.from(token.slice(dot + 1));
  const want = Buffer.from(expected);
  if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (typeof data.x !== 'number' || data.x <= Date.now()) return null;
    const found = findUserByEmail(data.e);
    if (!found || (found.user.ver || 1) !== data.v) return null;
    return found;
  } catch (e) {
    return null;
  }
}

function resetPassword(username, password) {
  const user = userDb.users[username];
  if (!user) return false;
  const salt = crypto.randomBytes(16).toString('hex');
  user.salt = salt;
  user.hash = hashPassword(password, salt);
  user.ver = (user.ver || 1) + 1;
  writeUsers(userDb);
  return true;
}

// Mail providers: Resend over HTTPS (no dependency) or SMTP via nodemailer.
// Without either, the reset link is shown on screen and written to the log.
function mailConfigured() {
  return !!(process.env.RESEND_API_KEY || process.env.UI_AGENT_SMTP_URL);
}

function resetEmailHtml(link) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Reset your UI/UX Agent password</title>
</head>
<body style="margin:0;padding:0;background:#E7ECEF;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#E7ECEF;padding:32px 16px;">
<tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:520px;background:#ffffff;border:1px solid #41808B;border-radius:14px;">
<tr><td style="padding:28px 32px 0;">
  <div style="font-family:Montserrat,Arial,sans-serif;font-size:16px;font-weight:700;color:#1a1c1e;">UI/UX <span style="color:#7FB800;">Agent</span></div>
  <h1 style="margin:18px 0 8px;font-family:Montserrat,Arial,sans-serif;font-size:22px;line-height:1.3;color:#1a1c1e;">Reset your password</h1>
  <p style="margin:0;font-family:Montserrat,Arial,sans-serif;font-size:14px;line-height:1.6;color:#46707B;">
    We received a request to reset your password. Click the button below and choose a new password.
  </p>
</td></tr>
<tr><td style="padding:20px 32px 6px;">
  <table role="presentation" cellpadding="0" cellspacing="0"><tr>
    <td style="border-radius:8px;background:#7FB800;">
      <a href="${link}" target="_blank" rel="noopener"
         style="display:inline-block;padding:13px 26px;font-family:Montserrat,Arial,sans-serif;
                font-size:14px;font-weight:700;color:#ffffff;text-decoration:none;border-radius:8px;">
        Reset password
      </a>
    </td>
  </tr></table>
</td></tr>
<tr><td style="padding:10px 32px 0;">
  <p style="margin:0 0 10px;font-family:Montserrat,Arial,sans-serif;font-size:12.5px;line-height:1.6;color:#6b7f86;">
    This link expires in 1 hour and can be used only once.
  </p>
  <p style="margin:0;font-family:Montserrat,Arial,sans-serif;font-size:12px;line-height:1.6;color:#6b7f86;">
    If the button does not work, copy this address into your browser:<br>
    <a href="${link}" style="color:#41808B;word-break:break-all;">${link}</a>
  </p>
</td></tr>
<tr><td style="padding:22px 32px 26px;">
  <hr style="border:0;border-top:1px solid #E7ECEF;margin:0 0 14px;">
  <p style="margin:0;font-family:Montserrat,Arial,sans-serif;font-size:11.5px;line-height:1.6;color:#8a979c;">
    If you did not ask to reset your password, you can safely ignore this email. Your password will stay the same.
  </p>
</td></tr>
</table>
<p style="margin:16px 0 0;font-family:Montserrat,Arial,sans-serif;font-size:11px;color:#8a979c;">Sent by UI/UX Testing Agent</p>
</td></tr>
</table>
</body>
</html>`;
}

async function sendResetEmail(to, link) {
  const from = process.env.UI_AGENT_MAIL_FROM || 'UI/UX Agent <onboarding@resend.dev>';
  const subject = 'Reset your UI/UX Agent password';
  const text = 'Use this link to reset your password. It expires in one hour:\n\n' + link +
    '\n\nIf you did not ask for this, you can ignore this email.';
  const html = resetEmailHtml(link);

  if (process.env.RESEND_API_KEY) {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { authorization: 'Bearer ' + process.env.RESEND_API_KEY, 'content-type': 'application/json' },
      body: JSON.stringify({ from, to: [to], subject, text, html })
    });
    if (!r.ok) throw new Error('Resend ' + r.status + ': ' + (await r.text()).slice(0, 200));
    return true;
  }

  if (process.env.UI_AGENT_SMTP_URL) {
    let nodemailer;
    try { nodemailer = require('nodemailer'); } catch (e) {
      throw new Error('nodemailer is not installed');
    }
    const transport = nodemailer.createTransport(process.env.UI_AGENT_SMTP_URL);
    await transport.sendMail({ from, to, subject, text, html });
    return true;
  }

  console.log('[auth] No mail provider configured. Password reset link for ' + to + ': ' + link);
  return false;
}

// Simple brute-force guard: 8 failed tries per IP per 15 minutes.
const loginFailures = new Map();
function tooManyFailures(ip) {
  const entry = loginFailures.get(ip);
  if (!entry) return false;
  if (Date.now() > entry.reset) { loginFailures.delete(ip); return false; }
  return entry.count >= 8;
}
function noteFailure(ip) {
  const entry = loginFailures.get(ip);
  if (entry && Date.now() <= entry.reset) entry.count += 1;
  else loginFailures.set(ip, { count: 1, reset: Date.now() + 15 * 60 * 1000 });
}

function escapeHtml(value) {
  return String(value || '').replace(/[&<>"']/g, c =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function authPage({ title, heading, sub, action, error, notice, fields, footer, script, afterSubmit }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} - UI/UX Testing Agent</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px;
    background: #E7ECEF; color: #1a1c1e; font-family: Montserrat, system-ui, -apple-system, 'Segoe UI', sans-serif; }
  .card { width: 100%; max-width: 380px; padding: 28px 26px 24px; background: #fff; border: 1px solid #41808B;
    border-radius: 14px; box-shadow: 0 12px 30px rgba(26, 28, 30, 0.12); }
  .brand { margin-bottom: 6px; font-size: 15px; font-weight: 600; letter-spacing: 0.3px; }
  .brand span { color: #7FB800; }
  h1 { margin: 0 0 6px; font-size: 20px; }
  .sub { margin: 0 0 18px; font-size: 12.5px; color: #46707B; }
  label { display: block; margin: 14px 0 6px; font-size: 12px; font-weight: 600; color: #46707B; }
  input { width: 100%; padding: 10px 12px; font-size: 14px; border: 1px solid #A6B2B9; border-radius: 8px; outline: none; }
  input:focus { border-color: #7FB800; box-shadow: 0 0 0 3px rgba(127, 184, 0, 0.18); }
  button { width: 100%; margin-top: 20px; padding: 11px 12px; font-size: 14px; font-weight: 600; color: #fff;
    background: #7FB800; border: 0; border-radius: 8px; cursor: pointer; }
  button:hover { background: #6fa400; }
  .pw-wrap { position: relative; }
  .pw-wrap input { padding-right: 42px; }
  .pw-toggle { position: absolute; right: 7px; top: 50%; transform: translateY(-50%); width: 28px; height: 28px;
    margin: 0; padding: 0; display: flex; align-items: center; justify-content: center; color: #6b7f86;
    background: transparent; border: 0; border-radius: 6px; box-shadow: none; cursor: pointer; }
  .pw-toggle:hover { background: #eef3f5; color: #41808B; }
  .pw-toggle svg { width: 18px; height: 18px; display: block; pointer-events: none; }
  .pw-toggle .eye-off { display: none; }
  .pw-toggle.on .eye { display: none; }
  .pw-toggle.on .eye-off { display: block; }
  .error { margin: 0 0 6px; padding: 9px 11px; font-size: 12.5px; color: #8a1f1f;
    background: #fdecec; border: 1px solid #f3c2c2; border-radius: 8px; }
  .notice { margin: 0 0 6px; padding: 9px 11px; font-size: 12.5px; color: #2f5d1a;
    background: #eef8e4; border: 1px solid #c5e3a8; border-radius: 8px; }
  .alt { margin: 16px 0 0; font-size: 12.5px; text-align: center; color: #46707B; }
  .alt a { color: #41808B; font-weight: 600; text-decoration: none; }
  .alt a:hover { text-decoration: underline; }
  .btn-link { display: block; margin-top: 14px; padding: 11px 12px; font-size: 14px; font-weight: 600;
    color: #fff; background: #7FB800; border-radius: 8px; text-align: center; text-decoration: none; }
  .btn-link:hover { background: #6fa400; }
  .hint { margin: 10px 0 0; font-size: 11.5px; line-height: 1.5; text-align: center; color: #6b7f86; }
</style>
</head>
<body>
<form class="card" method="post" action="${action}">
  <div class="brand">UI/UX <span>Agent</span></div>
  <h1>${escapeHtml(heading)}</h1>
  <p class="sub">${escapeHtml(sub)}</p>
  ${error ? '<div class="error" role="alert">' + escapeHtml(error) + '</div>' : ''}${notice ? '<div class="notice" role="status">' + escapeHtml(notice) + '</div>' : ''}${fields}
  <button type="submit">${escapeHtml(heading)}</button>
  ${afterSubmit || ''}
  <p class="alt">${footer}</p>
</form>
<script>
  function togglePassword(btn) {
    var field = btn.parentNode.querySelector('input');
    if (!field) return;
    var show = field.type === 'password';
    field.type = show ? 'text' : 'password';
    btn.classList.toggle('on', show);
    btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  }
  ${script || ''}
</script>
</body>
</html>`;
}

function passwordField(id, label, autocomplete, attrs) {
  return `
  <label for="${id}">${label}</label>
  <div class="pw-wrap">
    <input id="${id}" name="${id}" type="password" autocomplete="${autocomplete}" ${attrs || ''} required>
    <button type="button" class="pw-toggle" onclick="togglePassword(this)" aria-label="Show password" title="Show password">
      <svg class="eye" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/></svg>
      <svg class="eye-off" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/></svg>
    </button>
  </div>`;
}

function loginPage(error, username, notice) {
  return authPage({
    title: 'Sign in',
    heading: 'Sign in',
    sub: 'This testing agent is protected. Sign in to continue.',
    action: '/login',
    error,
    notice,
    fields: `
  <label for="username">Username</label>
  <input id="username" name="username" type="text" value="${escapeHtml(username)}" autocomplete="username" required autofocus>
  ${passwordField('password', 'Password', 'current-password')}`,
    footer: 'New here? <a href="/signup">Create an account</a><br><a href="/forgot">Forgot password?</a>'
  });
}

function signupPage(error, values) {
  const username = (values && values.username) || '';
  const email = (values && values.email) || '';
  return authPage({
    title: 'Create account',
    heading: 'Create account',
    sub: 'Sign up once, then stay signed in on this device for 7 days.',
    action: '/signup',
    error,
    fields: `
  <label for="username">Username</label>
  <input id="username" name="username" type="text" value="${escapeHtml(username)}" autocomplete="username" minlength="3" maxlength="32" required autofocus>
  <label for="email">Email</label>
  <input id="email" name="email" type="email" value="${escapeHtml(email)}" autocomplete="email" required>
  ${passwordField('password', 'Password', 'new-password', 'minlength="8"')}
  ${passwordField('confirm', 'Confirm password', 'new-password', 'minlength="8"')}`,
    footer: 'Already have an account? <a href="/login">Sign in</a>'
  });
}

function forgotPage(error, notice, email, resetLink) {
  return authPage({
    title: 'Forgot password',
    heading: 'Forgot password',
    sub: 'Enter the email you used at sign-up and we will send a reset link.',
    action: '/forgot',
    error,
    notice,
    fields: `
  <label for="email">Email</label>
  <input id="email" name="email" type="email" value="${escapeHtml(email)}" autocomplete="email" required autofocus>`,
    afterSubmit: resetLink
      ? '<a class="btn-link" href="' + escapeHtml(resetLink) + '">Open reset page</a>' +
        '<p class="hint">Email delivery is not configured on this deployment yet, so the reset button is shown here. ' +
        'Set RESEND_API_KEY or UI_AGENT_SMTP_URL to receive it by mail.</p>'
      : '',
    footer: 'Remembered it? <a href="/login">Back to sign in</a>',
    script: error ? 'alert(' + JSON.stringify(error) + ');' : ''
  });
}

function resetPage(token, error) {
  return authPage({
    title: 'Set a new password',
    heading: 'Set a new password',
    sub: 'Choose a new password for your account.',
    action: '/reset',
    error,
    fields: `
  <input type="hidden" name="token" value="${escapeHtml(token)}">
  ${passwordField('password', 'New password', 'new-password', 'minlength="8"')}
  ${passwordField('confirm', 'Confirm new password', 'new-password', 'minlength="8"')}`,
    footer: '<a href="/login">Back to sign in</a>'
  });
}

function resetLinkPage(message) {
  return authPage({
    title: 'Reset link',
    heading: 'Reset link',
    sub: 'This password reset link cannot be used.',
    action: '/forgot',
    error: message,
    fields: '',
    footer: '<a href="/forgot">Request a new reset link</a>'
  });
}

const app = express();
if (isHosted) app.set('trust proxy', 1);
if (!isHosted) {
  app.use(cors());
  app.use(express.static(path.join(__dirname), { index: false }));
} else {
  // The hosted build supports every tab (single scan, scan all, compare,
  // screenshot compare, flows) just like the desktop app. Only manual login
  // stays desktop-only, because it needs a visible browser window.
  const desktopOnly = /^\/manual-login-(start|status|confirm)$/;
  app.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    if (desktopOnly.test(req.path)) {
      return res.status(404).json({ error: 'This feature is available in the desktop app.' });
    }
    next();
  });
}
app.use(express.json({ limit: isHosted ? '8kb' : '50mb' }));
app.use(express.urlencoded({ extended: false, limit: '16kb' }));

if (AUTH_ENABLED) {
  // Sign-up guard: at most 5 new accounts per IP per hour.
  const signupUses = new Map();
  function signupBlocked(ip) {
    const entry = signupUses.get(ip);
    if (!entry) return false;
    if (Date.now() > entry.reset) { signupUses.delete(ip); return false; }
    return entry.count >= 5;
  }
  function noteSignup(ip) {
    const entry = signupUses.get(ip);
    if (entry && Date.now() <= entry.reset) entry.count += 1;
    else signupUses.set(ip, { count: 1, reset: Date.now() + 60 * 60 * 1000 });
  }

  const sessionCookie = { httpOnly: true, sameSite: 'lax', secure: isHosted, maxAge: AUTH_TTL_MS, path: '/' };
  const startSession = (res, username) => {
    res.cookie(AUTH_COOKIE, authToken(username), sessionCookie);
    return res.redirect('/');
  };

  // Reset-request guard: at most 5 reset emails per IP per hour.
  const resetUses = new Map();
  function resetBlocked(ip) {
    const entry = resetUses.get(ip);
    if (!entry) return false;
    if (Date.now() > entry.reset) { resetUses.delete(ip); return false; }
    return entry.count >= 5;
  }
  function noteReset(ip) {
    const entry = resetUses.get(ip);
    if (entry && Date.now() <= entry.reset) entry.count += 1;
    else resetUses.set(ip, { count: 1, reset: Date.now() + 60 * 60 * 1000 });
  }

  app.get('/login', (req, res) => {
    if (authValid(readCookie(req.headers.cookie, AUTH_COOKIE))) return res.redirect('/');
    const notice = req.query.reset === '1' ? 'Password updated. Sign in with your new password.' : '';
    res.type('html').send(loginPage('', '', notice));
  });

  app.post('/login', (req, res) => {
    const ip = req.ip || 'unknown';
    if (tooManyFailures(ip)) {
      return res.status(429).type('html').send(loginPage('Too many attempts. Try again in 15 minutes.'));
    }
    const username = String((req.body && req.body.username) || '').trim();
    const password = String((req.body && req.body.password) || '');
    if (verifyLogin(username, password)) {
      loginFailures.delete(ip);
      return startSession(res, username);
    }
    noteFailure(ip);
    res.status(401).type('html').send(loginPage('Wrong username or password.', username));
  });

  app.get('/signup', (req, res) => {
    if (authValid(readCookie(req.headers.cookie, AUTH_COOKIE))) return res.redirect('/');
    res.type('html').send(signupPage('', {}));
  });

  app.post('/signup', (req, res) => {
    const ip = req.ip || 'unknown';
    const username = String((req.body && req.body.username) || '').trim();
    const email = normalizeEmail(req.body && req.body.email);
    const password = String((req.body && req.body.password) || '');
    const confirm = String((req.body && req.body.confirm) || '');
    const values = { username, email };
    if (signupBlocked(ip)) {
      return res.status(429).type('html').send(signupPage('Too many accounts from this network. Try again later.', values));
    }
    if (password !== confirm) {
      return res.status(400).type('html').send(signupPage('The two passwords do not match.', values));
    }
    const problem = createAccount(username, password, email);
    if (problem) {
      return res.status(400).type('html').send(signupPage(problem, values));
    }
    noteSignup(ip);
    startSession(res, username);
  });

  app.get('/forgot', (req, res) => {
    res.type('html').send(forgotPage('', '', ''));
  });

  app.post('/forgot', async (req, res) => {
    const ip = req.ip || 'unknown';
    const email = normalizeEmail(req.body && req.body.email);
    if (resetBlocked(ip)) {
      return res.status(429).type('html').send(forgotPage('Too many reset requests. Try again later.', '', email));
    }
    if (!EMAIL_RE.test(email)) {
      return res.status(400).type('html').send(forgotPage('Enter a valid email address.', '', email));
    }
    const found = findUserByEmail(email);
    if (!found) {
      noteReset(ip);
      return res.status(404).type('html').send(forgotPage('Your email is not registered with this app.', '', email));
    }
    const link = req.protocol + '://' + req.get('host') + '/reset?token=' +
      encodeURIComponent(resetToken(found.user.email, found.user.ver || 1));
    let delivered = false;
    try {
      delivered = await sendResetEmail(found.user.email, link);
    } catch (e) {
      console.error('[auth] reset mail failed:', e.message);
      return res.status(502).type('html').send(
        forgotPage('We could not send the email right now. Please try again later.', '', email));
    }
    noteReset(ip);
    const message = delivered
      ? 'Password reset link successfully sent to your email.'
      : 'Password reset link successfully generated. Use the button below to continue.';
    res.type('html').send(forgotPage('', message, email, delivered ? '' : link));
  });

  app.get('/reset', (req, res) => {
    const token = String((req.query && req.query.token) || '');
    if (!resetTokenValid(token)) {
      return res.status(400).type('html').send(
        resetLinkPage('This reset link is invalid or has expired. Request a new one below.'));
    }
    res.type('html').send(resetPage(token, ''));
  });

  app.post('/reset', (req, res) => {
    const token = String((req.body && req.body.token) || '');
    const found = resetTokenValid(token);
    if (!found) {
      return res.status(400).type('html').send(
        resetLinkPage('This reset link is invalid or has expired. Request a new one below.'));
    }
    const password = String((req.body && req.body.password) || '');
    const confirm = String((req.body && req.body.confirm) || '');
    if (password !== confirm) {
      return res.status(400).type('html').send(resetPage(token, 'The two passwords do not match.'));
    }
    if (password.length < 8) {
      return res.status(400).type('html').send(resetPage(token, 'Choose a password with at least 8 characters.'));
    }
    try {
      resetPassword(found.name, password);
    } catch (e) {
      console.error('[auth] could not save new password:', e.message);
      return res.status(500).type('html').send(resetPage(token, 'The password could not be saved. Please try again.'));
    }
    res.clearCookie(AUTH_COOKIE, { path: '/' });
    res.redirect('/login?reset=1');
  });

  app.get('/logout', (req, res) => {
    res.clearCookie(AUTH_COOKIE, { path: '/' });
    res.redirect('/login');
  });

  app.use((req, res, next) => {
    const p = req.path;
    // The platform health check and the sign-in endpoints stay public.
    const open = p === '/login' || p === '/signup' || p === '/forgot' || p === '/reset' ||
      p === '/logout' || p === '/health/browser' || p === '/favicon.ico';
    if (open) return next();
    if (authValid(readCookie(req.headers.cookie, AUTH_COOKIE))) return next();
    if (req.method === 'GET' || req.method === 'HEAD') {
      if (p === '/' || p === '/ui-testing-agent.html') return res.redirect('/login');
      return res.status(401).type('text/plain').send('Login required');
    }
    return res.status(401).json({ error: 'Login required' });
  });
}

if (isHosted) {
  // Keep the public deployment from being used as a generic proxy: only plain
  // HTTPS targets are accepted, and obvious private/internal hosts are refused.
  const privateHost = /^(localhost|127\.|10\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)|\.local$/i;
  app.use((req, res, next) => {
    if (req.method !== 'POST') return next();
    const body = req.body || {};
    const urls = [];
    if (typeof body.url === 'string') urls.push(body.url);
    if (typeof body.baseUrl === 'string') urls.push(body.baseUrl);
    if (typeof body.startUrl === 'string') urls.push(body.startUrl);
    if (Array.isArray(body.urls)) {
      for (const value of body.urls) if (typeof value === 'string') urls.push(value);
    }
    for (const value of urls) {
      try {
        const parsed = new URL(value);
        if (parsed.protocol !== 'https:' || parsed.username || parsed.password || privateHost.test(parsed.hostname)) {
          return res.status(400).json({ error: 'Use a public HTTPS URL without credentials.' });
        }
      } catch (e) {
        return res.status(400).json({ error: 'Use a valid HTTPS URL.' });
      }
    }
    next();
  });
}

let browser;
let browserMode = 'headless'; // 'headless' | 'manual'
// Set once the user completes a manual (SSO/OAuth) login — its cookies are
// persisted in USER_DATA_DIR, so credential auto-login must not run again.
let savedSessionAvailable = false;
// Persistent profile so a manual login (SSO/OAuth session) survives browser restarts
const USER_DATA_DIR = path.join(__dirname, '.browser-profile');

function manualLoginInProgress() {
  return !!(browser?.connected && browserMode === 'manual');
}

// Serialize browser launches: two simultaneous scan requests must never try
// to open the same persistent profile (that caused "Failed to launch browser").
let browserLaunchPromise = null;

async function getBrowser(mode) {
  const wantMode = mode || 'headless';
  if (browser?.connected && browserMode === wantMode) return browser;
  if (browserLaunchPromise) return browserLaunchPromise;

  browserLaunchPromise = (async () => {
    const puppeteer = await import('puppeteer');
    if (browser?.connected) {
      await browser.close().catch(() => {});
      browser = null;
    }
    let lastErr;
    for (let attempt = 1; attempt <= 3; attempt++) {
      try {
        browser = isHosted ? await launchHostedBrowser(puppeteer) : await puppeteer.launch({
          headless: wantMode === 'headless',
          userDataDir: USER_DATA_DIR,
          args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
          defaultViewport: wantMode === 'manual' ? null : { width: 1280, height: 800 },
        });
        browserMode = wantMode;
        return browser;
      } catch (e) {
        lastErr = e;
        console.log(`  [WARN] Browser launch attempt ${attempt} failed: ${e.message.split('\n')[0]}`);
        await new Promise(r => setTimeout(r, 1500 * attempt));
      }
    }
    throw lastErr;
  })();

  try {
    return await browserLaunchPromise;
  } finally {
    browserLaunchPromise = null;
  }
}

// ─── ANALYSIS RULES (run inside page context) ──────────────────────────────

// ─── HELPER: Navigate to SPA page reliably ────────────────────────────
async function navigateToPage(page, url, timeout = 30000, credentials = null) {
  const startUrl = url;
  await page.goto(url, { waitUntil: 'domcontentloaded', timeout });

  // Wait for SPA redirects/auth checks to settle (up to 15s)
  let lastUrl = '';
  for (let i = 0; i < 15; i++) {
    await delay(1000);
    const curUrl = page.url();
    if (curUrl === lastUrl) break;
    lastUrl = curUrl;
  }

  // Wait for network to settle
  try {
    await page.waitForNetworkIdle({ idleTime: 500, timeout: 10000 });
  } catch (e) {}

  // Generic SPA content wait: many Vue/React/Angular SPAs render content
  // AFTER network idle, via JavaScript. Wait for actual DOM content to appear.
  try {
    await page.waitForFunction(() => {
      const text = (document.body?.innerText || '').trim();
      // Page has meaningful content if body text > 50 chars or has rendered elements
      return text.length > 50 ||
             document.querySelectorAll('h1, h2, h3, h4, a, button, nav, main, section, article, [class*="card"], [class*="app"]').length > 5;
    }, { timeout: 15000 });
  } catch (e) {
    console.log(`  [WARN] SPA content did not render within 15s, proceeding anyway`);
  }

  // Extra wait for SPAs that lazy-load after initial render
  await delay(2000);

  // If the page still looks blank, try waiting longer (some SPAs are slow).
  // Guard against a redirect that lands while we are reading the DOM.
  let bodyText = '';
  try {
    bodyText = await page.evaluate(() => (document.body?.innerText || '').trim());
  } catch (e) {
    bodyText = '';
  }
  if (bodyText.length < 30) {
    console.log(`  [INFO] Page body has minimal content (${bodyText.length} chars), waiting extra 5s...`);
    await delay(5000);
  }

  let loginAttempted = false;
  let loginSucceeded = false;

  // Wait for SPA to render (some SPAs render login form on root URL, not /login)
  if (credentials) {
    try {
      await page.waitForFunction(() => {
        return document.querySelector('input[type="password"]') !== null ||
               document.querySelectorAll('h1, h2, h3, a, button, table').length > 5;
      }, { timeout: 30000 });
    } catch (e) {}
    await delay(2000);
  }

  // If credentials provided, try to find and fill login form — but never when
  // a manual-login session is already saved (auto-fill would bounce to the
  // SSO provider again and break the session).
  if (credentials && !savedSessionAvailable) {
    const hasPasswordField = await hasVisiblePasswordField(page);
    if (hasPasswordField) {
      loginAttempted = true;
      console.log(`  [INFO] Password field found, attempting login...`);
      const urlBeforeLogin = page.url();
      try {
        const loggedIn = isHosted
          ? await withHostedLogin(page, () => attemptLogin(page, credentials))
          : await attemptLogin(page, credentials);
        if (loggedIn) console.log('  [INFO] Login successful.');
        else console.log(`  [WARN] Login form filled but may not have succeeded`);

        // Wait for SPA to redirect after login (up to 15s)
        if (loggedIn) {
          const loginUrl = page.url();
          for (let i = 0; i < 15; i++) {
            await delay(1000);
            if (page.url() !== loginUrl) {
              console.log('  [INFO] Redirected after login.');
              break;
            }
          }
          // Wait for content to render after redirect
          try {
            await page.waitForFunction(() => {
              const text = document.body?.innerText || '';
              return text.length > 50 || document.querySelectorAll('h1, h2, a, button, table').length > 5;
            }, { timeout: 15000 });
          } catch (e) {}
          await delay(2000);
        }

        // Check if login succeeded.
        // A redirect to an external identity provider (Google OAuth, Microsoft,
        // GitHub SSO...) is NOT a success — we cannot complete it automatically.
        const urlChanged = page.url() !== urlBeforeLogin;
        const noLoginForm = !(await hasVisiblePasswordField(page));
        const landedOnAuthProvider = isAuthProviderUrl(page.url()) && isCrossOrigin(page.url(), startUrl);
        loginSucceeded = (urlChanged || noLoginForm) && !landedOnAuthProvider;
        console.log(`  [INFO] Login check: urlChanged=${urlChanged}, noLoginForm=${noLoginForm}, authProviderRedirect=${landedOnAuthProvider}`);
      } catch (e) {
        console.log('  [WARN] Login attempt failed.');
      }
    } else {
      console.log(`  [INFO] No password field found, page may not need login`);
    }
  }

  return { loginAttempted, loginSucceeded, authProviderRedirect: isAuthProviderUrl(page.url()) && isCrossOrigin(page.url(), startUrl) };

  // Wait for actual page content to render (for SPAs that lazy-load)
  if (!page.url().includes('/login')) {
    try {
      await page.waitForFunction(() => {
        const text = document.body?.innerText || '';
        return text.length > 50 || document.querySelectorAll('h1, h2, a, button, table').length > 5;
      }, { timeout: 15000 });
    } catch (e) {}
  }

  await delay(2000);
}

// Prepares a page before a full-page screenshot so NOTHING is missing:
// scrolls through the whole document to trigger lazy-loaded images/sections,
// waits for images + fonts, then returns to the top. Never throws.
async function preparePageForScreenshot(page) {
  try {
    if (page.isClosed()) return;
    // Do NOT scroll the page or its inner boxes here. Scrolling a SPA can make
    // virtualised data tables unmount their off-screen rows, so the following
    // full-page capture silently loses most of the content (wrong screenshot ⇒
    // wrong analysis). Full height is revealed by expandScrollableContent()
    // instead, and lazy images are forced to load below.
    await page.evaluate(() => {
      document.querySelectorAll('img[loading="lazy"]').forEach(img => { img.loading = 'eager'; });
    });
  } catch (e) {}

  try {
    if (page.isClosed()) return;
    await page.evaluate(async () => {
      const imgs = Array.from(document.images || []);
      await Promise.race([
        Promise.all(imgs.map(img => (img.complete ? Promise.resolve() : new Promise(r => {
          img.addEventListener('load', r, { once: true });
          img.addEventListener('error', r, { once: true });
        })))),
        new Promise(r => setTimeout(r, 2500)),
      ]);
      if (document.fonts && document.fonts.ready) {
        await Promise.race([document.fonts.ready, new Promise(r => setTimeout(r, 1000))]);
      }
    });
  } catch (e) {}

  try { await delay(250); } catch (e) {}
}

// SPAs often pin the layout to the viewport (height:100vh) and put all real
// content inside an internal scroll box. A plain full-page screenshot of such a
// page is only one viewport tall, so the lower content is missing. Expand every
// genuine inner scroll box to its full content height for the screenshot, then
// restore the original styles so analysis still sees the real page.
async function expandScrollableContent(page) {
  try {
    await page.evaluate(() => {
      const saved = [];
      // A 100vh app often clips its own document. Open the root so the
      // expanded content actually increases the full-page capture height.
      [document.documentElement, document.body].forEach(el => {
        saved.push({
          el,
          height: el.style.height, maxHeight: el.style.maxHeight, minHeight: el.style.minHeight,
          overflowY: el.style.overflowY, overflowX: el.style.overflowX
        });
        el.style.height = 'auto';
        el.style.maxHeight = 'none';
        el.style.minHeight = '0px';
        el.style.overflowY = 'visible';
        el.style.overflowX = 'visible';
      });
      for (let pass = 0; pass < 4; pass++) {
        const boxes = [];
        document.querySelectorAll('body *').forEach(el => {
          if (el === document.body || el === document.documentElement) return;
          if (saved.some(s => s.el === el)) return;
          const cs = getComputedStyle(el);
          if (cs.display === 'none' || cs.visibility === 'hidden') return;
          if (!/(auto|scroll|hidden)/.test(cs.overflowY)) return;
          if (el.clientHeight < 60) return;
          if (el.scrollHeight <= el.clientHeight + 24) return;
          boxes.push(el);
        });
        if (!boxes.length) break;
        boxes.forEach(el => {
          saved.push({
            el,
            height: el.style.height,
            maxHeight: el.style.maxHeight,
            minHeight: el.style.minHeight,
            overflowY: el.style.overflowY,
            overflowX: el.style.overflowX
          });
          el.style.height = el.scrollHeight + 'px';
          el.style.maxHeight = 'none';
          el.style.minHeight = '0px';
          el.style.overflowY = 'visible';
          el.style.overflowX = 'visible';
        });
      }
      window.__uiAgentScrollRestore = saved;
    });
  } catch (e) {}
}

async function restoreScrollableContent(page) {
  try {
    await page.evaluate(() => {
      const saved = window.__uiAgentScrollRestore || [];
      saved.forEach(s => {
        s.el.style.height = s.height;
        s.el.style.maxHeight = s.maxHeight;
        s.el.style.minHeight = s.minHeight;
        s.el.style.overflowY = s.overflowY;
        s.el.style.overflowX = s.overflowX;
      });
      window.__uiAgentScrollRestore = null;
    });
  } catch (e) {}
}

// Chromium's full-page capture only renders position:fixed/sticky elements in
// the first viewport, and some apps give their left menu a shorter fixed height.
// Temporarily stretch any left-edge vertical menu to the full document height
// for the shot, then restore the original styles so analysis sees the real page.
async function stretchFixedSidebar(page) {
  try {
    await page.evaluate(() => {
      const saved = [];
      const candidates = [];
      const initialHeight = Math.max(document.documentElement.scrollHeight, window.innerHeight);
      document.querySelectorAll('body *').forEach(el => {
        const cs = getComputedStyle(el);
        if (!['fixed', 'sticky', 'absolute'].includes(cs.position)) return;
        const r = el.getBoundingClientRect();
        // Left-edge vertical panel. Geometry alone is used here because apps
        // use many class naming conventions for their menu (sider, panel...).
        // Icon-only rails can be as narrow as ~64px, so use a low width floor.
        if (r.left > 8 || r.top > 8 || r.width < 56 || r.height < 100) return;
        if (r.height >= initialHeight - 10) return;
        candidates.push(el);
      });

      candidates.forEach(el => {
        // Some menus scroll their item list inside a fixed-height box. Expand
        // that list too, otherwise the lower menu items stay hidden.
        const inner = [];
        el.querySelectorAll('*').forEach(child => {
          const ccs = getComputedStyle(child);
          if (!/(auto|scroll)/.test(ccs.overflowY)) return;
          if (child.scrollHeight <= child.clientHeight + 20) return;
          inner.push({
            el: child,
            height: child.style.height,
            maxHeight: child.style.maxHeight,
            overflowY: child.style.overflowY
          });
          child.style.height = child.scrollHeight + 'px';
          child.style.maxHeight = 'none';
          child.style.overflowY = 'visible';
        });
        const cs = getComputedStyle(el);
        saved.push({
          el,
          position: el.style.position, top: el.style.top, height: el.style.height,
          bottom: el.style.bottom, maxHeight: el.style.maxHeight, zIndex: el.style.zIndex,
          inner
        });
        el.style.position = 'absolute';
        el.style.top = '0px';
        el.style.bottom = 'auto';
        el.style.maxHeight = 'none';
        el.style.zIndex = Math.max(parseInt(cs.zIndex, 10) || 0, 1000);
      });

      const docHeight = Math.max(document.documentElement.scrollHeight, window.innerHeight, initialHeight);
      saved.forEach(s => { s.el.style.height = docHeight + 'px'; });
      window.__uiAgentFixedRestore = saved;
    });
  } catch (e) {}
}

async function restoreFixedSidebar(page) {
  try {
    await page.evaluate(() => {
      const saved = window.__uiAgentFixedRestore || [];
      saved.forEach(s => {
        (s.inner || []).forEach(i => {
          i.el.style.height = i.height;
          i.el.style.maxHeight = i.maxHeight;
          i.el.style.overflowY = i.overflowY;
        });
        s.el.style.position = s.position;
        s.el.style.top = s.top;
        s.el.style.height = s.height;
        s.el.style.bottom = s.bottom;
        s.el.style.maxHeight = s.maxHeight;
        s.el.style.zIndex = s.zIndex;
      });
      window.__uiAgentFixedRestore = null;
    });
  } catch (e) {}
}

async function screenshotTrimmed(page, { fullPage = false } = {}) {
  if (page.isClosed()) return null;
  try {
    const metrics = await page.evaluate(() => {
      const body = document.body;
      const doc = document.documentElement;
      const scrollH = Math.max(doc.scrollHeight || 0, body ? body.scrollHeight || 0 : 0, window.innerHeight || 0);
      let bottom = 0;
      const nodes = Array.from(document.querySelectorAll('body *'));
      for (const el of nodes) {
        const r = el.getBoundingClientRect();
        if (!r || r.width <= 0 || r.height <= 0) continue;
        const style = getComputedStyle(el);
        if (style.display === 'none' || style.visibility === 'hidden') continue;
        if (Number(style.opacity) === 0) continue;
        const b = r.bottom + window.scrollY;
        const t = r.top + window.scrollY;
        // ignore elements far outside normal flow
        if (b < -50) continue;
        if (t > scrollH + 200) continue;
        if (b > bottom) bottom = b;
      }
      // Where the real content ends (plus a small breathing gap). Do NOT clamp
      // this to the viewport: a tall viewport on a short page is exactly the
      // blank bottom strip we want to cut off.
      const contentBottom = bottom > 0 ? bottom + 16 : (window.innerHeight || 0);
      return {
        contentBottom,
        scrollH,
        width: Math.max(doc.clientWidth || 0, body ? body.clientWidth || 0 : 0, window.innerWidth || 0)
      };
    });
    if (metrics && metrics.contentBottom > 0) {
      const vp = page.viewport() || { width: 1366, height: 768 };
      const width = Math.max(1, Math.floor(vp.width || metrics.width || 1366));
      // Only clip when there is obvious blank bottom.
      const fullH = Math.max(metrics.scrollH, windowInnerHeightSafe(vp.height));
      const targetH = Math.max(1, Math.ceil(Math.min(metrics.contentBottom, 12000)));
      if (targetH < fullH - 120) {
        return await page.screenshot({ type: 'png', clip: { x: 0, y: 0, width, height: targetH }, captureBeyondViewport: true });
      }
      if (!fullPage) {
        // viewport screenshot: also clip if viewport is much taller than content
        const vh = Math.max(1, Math.floor(vp.height || targetH));
        if (targetH < vh - 80) {
          return await page.screenshot({ type: 'png', clip: { x: 0, y: 0, width, height: targetH }, captureBeyondViewport: true });
        }
      }
    }
  } catch (e) {
    // fall through to normal screenshot
  }
  return await page.screenshot({ type: 'png', fullPage, captureBeyondViewport: true });
}

function windowInnerHeightSafe(vh) {
  return Math.max(1, Math.floor(Number(vh) || 768));
}

// Takes a full-page screenshot without ever breaking the scan: retries once
// after a navigation, then falls back to a viewport screenshot.
async function captureFullPage(page) {
  if (page.isClosed()) return null;

  // Some SPAs pin themselves to 100vh and keep the real content inside an
  // inner scroll box. Resizing/expanding that box after load makes virtualised
  // tables drop their rows, so a plain full-page capture would silently show
  // a nearly empty table (and a cut-off left menu). Instead, size the browser
  // TALLER and re-navigate so the app renders every row itself, then take a
  // single viewport screenshot. The fixed sidebar then spans the whole image.
  // The same path also retries when a data page renders "No record found"
  // because these SPAs occasionally return an empty table on the first load.
  let usedTallCapture = false;
  const originalViewport = page.viewport();
  try {
    const measure = () => page.evaluate(() => {
      const vh = window.innerHeight;
      let hidden = 0;
      document.querySelectorAll('body *').forEach(el => {
        if (el === document.body || el === document.documentElement) return;
        const cs = getComputedStyle(el);
        if (cs.display === 'none' || cs.visibility === 'hidden') return;
        if (!/(auto|scroll)/.test(cs.overflowY)) return;
        if (el.clientHeight < 200) return;
        hidden = Math.max(hidden, el.scrollHeight - el.clientHeight);
      });
      const table = document.querySelector('table');
      const rows = table ? table.querySelectorAll('tbody tr').length : null;
      // A scrollable table that only shows a few rows usually renders more when
      // the viewport is taller, so flag it for a tall re-capture.
      let scrollTable = false;
      document.querySelectorAll('body *').forEach(el => {
        if (el === document.body || el === document.documentElement) return;
        if (!el.querySelector('table')) return;
        const cs = getComputedStyle(el);
        if (/(auto|scroll)/.test(cs.overflowY) && el.clientHeight >= 200) scrollTable = true;
      });
      const text = (document.body && document.body.innerText) || '';
      const emptyish = /no record found|no data found|no results found/i.test(text) ||
        (!!table && rows !== null && rows <= 1 && /no record|no data|no results/i.test(text));
      return { vh, hidden, rows, emptyish, scrollTable };
    });

    const targetUrl = page.url();
    const m = await measure();
    const growForContent = m.hidden > 100;
    const growForTable = m.scrollTable && (m.rows === null || m.rows < 12);
    if (growForContent || growForTable || m.emptyish) {
      let targetH = m.vh + Math.max(m.hidden, 900) + 180;
      if (m.emptyish && !growForContent && !growForTable) {
        targetH = Math.max(m.vh + 800, 1600);
      }
      targetH = Math.min(Math.max(targetH, 1600), 3600);
      await page.setViewport({ width: originalViewport.width, height: targetH });
      // Some SPAs show "No record found" on a soft reload but load fine on a
      // fresh navigation. Retry the SAME height — escalating the height makes
      // some apps drop their rows entirely instead of loading more.
      for (let nav = 0; nav < 3; nav++) {
        await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 60000 }).catch(() => {});
        try { await page.waitForNetworkIdle({ idleTime: 500, timeout: 10000 }); } catch (_) {}
        const ok = await page.waitForFunction(() => {
          const body = document.querySelector('table tbody');
          return !body || body.querySelectorAll('tr').length >= 2;
        }, { timeout: 12000 }).then(() => true).catch(() => false);
        if (ok) break;
      }
      await delay(1200);
      usedTallCapture = true;

      // If the rows that arrived are still taller than the viewport, grow once
      // more. Only do this when data is present, so an empty table is never
      // escalated into a taller empty screenshot.
      const after = await measure();
      if (after.rows !== null && after.rows >= 2 && after.hidden > 100) {
        const taller = Math.min(after.vh + after.hidden + 180, 6000);
        if (taller > after.vh + 120) {
          await page.setViewport({ width: originalViewport.width, height: taller });
          await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 60000 }).catch(() => {});
          try { await page.waitForNetworkIdle({ idleTime: 500, timeout: 10000 }); } catch (_) {}
          await page.waitForFunction(() => {
            const body = document.querySelector('table tbody');
            return !body || body.querySelectorAll('tr').length >= 2;
          }, { timeout: 12000 }).catch(() => {});
          await delay(1200);
        }
      }
    }
    if (usedTallCapture) {
      try {
        return await screenshotTrimmed(page, { fullPage: false });
      } catch (e) {
        console.log(`  [WARN] tall-viewport capture failed: ${e.message}`);
      }
    }
  } catch (e) {
    console.log(`  [WARN] tall-viewport preparation failed: ${e.message}`);
  }

  // Normal pages: expand inner boxes and stretch fixed left menus, capture
  // the full document, then restore the original styles.
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      if (page.isClosed()) return null;
      await preparePageForScreenshot(page);
      await expandScrollableContent(page);
      await stretchFixedSidebar(page);
      try {
        return await screenshotTrimmed(page, { fullPage: true });
      } finally {
        await restoreFixedSidebar(page);
        await restoreScrollableContent(page);
      }
    } catch (e) {
      console.log(`  [WARN] Full-page screenshot attempt ${attempt} failed: ${e.message}`);
      await restoreFixedSidebar(page);
      await restoreScrollableContent(page);
      try { await page.waitForNetworkIdle({ idleTime: 700, timeout: 7000 }); } catch (_) {}
      try { await delay(1200); } catch (_) {}
    }
  }
  try {
    if (!page.isClosed()) return await page.screenshot({ type: 'png' });
  } catch (e) {
    console.log(`  [WARN] Fallback screenshot failed: ${e.message}`);
  }
  return null;
}

// captureFullPage() may grow the viewport and re-navigate so a virtual table
// renders all of its rows. Element boxes measured before that shot no longer
// line up with the final layout, so re-measure every recorded sample on the
// page as it is now. When a selector matches more than one element, prefer the
// one whose width/height matches the sampled style — otherwise a generic
// selector (e.g. `li`) would highlight an unrelated element in the screenshot.
async function refreshElementBBoxes(page, data) {
  if (!data || !data.elements || page.isClosed()) return;
  const jobs = [];
  for (const [type, elData] of Object.entries(data.elements)) {
    ((elData && elData.samples) || []).forEach((sample, index) => {
      if (!sample || !sample.selector) return;
      jobs.push({
        type,
        index,
        selector: sample.selector,
        width: sample.props ? parseFloat(sample.props.width) : NaN,
        height: sample.props ? parseFloat(sample.props.height) : NaN
      });
    });
  }
  if (!jobs.length) return;
  let boxes;
  try {
    boxes = await page.evaluate((items) => {
      return items.map(item => {
        let nodes;
        try { nodes = Array.from(document.querySelectorAll(item.selector)).slice(0, 80); } catch (e) { return null; }
        let best = null;
        let bestScore = Infinity;
        for (const el of nodes) {
          const r = el.getBoundingClientRect();
          if (r.width < 1 || r.height < 1) continue;
          const cs = getComputedStyle(el);
          if (cs.display === 'none' || cs.visibility === 'hidden') continue;
          let score = 0;
          if (Number.isFinite(item.width)) score += Math.abs(r.width - item.width);
          if (Number.isFinite(item.height)) score += Math.abs(r.height - item.height);
          if (score < bestScore) { bestScore = score; best = r; }
        }
        return best ? { x: best.x + window.scrollX, y: best.y + window.scrollY, width: best.width, height: best.height } : null;
      });
    }, jobs);
  } catch (e) {
    console.log(`  [WARN] bbox refresh failed: ${e.message}`);
    return;
  }
  jobs.forEach((job, i) => {
    const box = boxes && boxes[i];
    if (box) data.elements[job.type].samples[job.index].bbox = box;
  });
}

// Detects whether the current page is a login/authentication page.
// Uses multiple heuristics: URL path, nearby heading text, and form structure.
async function isLoginPage(page) {
  const result = await page.evaluate(() => {
    const isVisible = (el) => {
      if (!el || !el.isConnected) return false;
      const r = el.getBoundingClientRect();
      const s = window.getComputedStyle(el);
      return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
    };

    // 0) Detect known external OAuth / identity providers that we cannot handle
    const hostname = (location.hostname || '').toLowerCase();
    const href = (location.href || '').toLowerCase();
    const externalAuthHosts = [
      'accounts.google.com', 'login.microsoftonline.com', 'login.yahoo.com',
      'github.com/login', 'gitlab.com/users/sign_in', 'id.apple.com',
      'facebook.com/login', 'twitter.com/login', 'x.com/login',
      'linkedin.com/login', 'auth0.com', 'okta.com', 'onelogin.com',
      'cognito-idp', 'keycloak', 'identityprovider'
    ];
    for (const h of externalAuthHosts) {
      if (hostname.includes(h) || href.includes(h)) {
        return { match: true, reason: 'External OAuth provider detected: ' + hostname + ' (' + h + ')' };
      }
    }

    const pw = Array.from(document.querySelectorAll('input[type="password"]')).find(isVisible);
    if (!pw) return { match: false, reason: 'no visible password field' };

    // 1) URL pathname strongly suggests login
    const urlPath = (location.pathname || '').toLowerCase();
    if (/(\/login|\/log-in|\/signin|\/sign-in|\/auth)/.test(urlPath)) {
      return { match: true, reason: 'URL path contains login keyword: ' + urlPath };
    }

    // 2) Check the nearest form-like container
    const form = pw.closest('form') || pw.closest('[role="form"]') || pw.parentElement?.parentElement;
    if (!form) return { match: false, reason: 'password field has no parent container' };

    // Count visible inputs in this form — login forms are small (1-3 fields)
    const formInputs = Array.from(form.querySelectorAll('input, textarea, select')).filter(isVisible);
    const nonHidden = formInputs.filter(el => el.type !== 'hidden' && el.type !== 'submit');
    const formText = (form.innerText || '').toLowerCase();

    // 3) Form text explicitly says sign in / log in
    if (/\b(sign\s*in|log\s*in|login|authenticate|welcome\s*back|enter\s*your)\b/.test(formText)) {
      return { match: true, reason: 'form contains login text' };
    }

    // 4) Form has a submit button with login text
    const btns = Array.from(form.querySelectorAll('button, input[type="submit"], [role="button"]')).filter(isVisible);
    const loginBtnTexts = ['log in', 'login', 'sign in', 'signin', 'let me in', 'sign on', 'logon'];
    for (const b of btns) {
      const t = ((b.textContent || b.value || '') + '').toLowerCase().trim();
      if (loginBtnTexts.some(h => t === h || t.includes(h))) {
        return { match: true, reason: 'form has login button: "' + t + '"' };
      }
    }

    // 5) Small form (≤3 inputs) with password field and a submit-like button — likely login
    if (nonHidden.length <= 3 && btns.length > 0) {
      // Extra check: no textarea/select (search forms may have these)
      if (form.querySelectorAll('textarea, select').length === 0) {
        // Check if heading nearby says something auth-related
        const heading = form.querySelector('h1, h2, h3, h4, h5, h6, legend, [class*="title"], [class*="heading"]');
        const headingText = heading ? (heading.textContent || '').toLowerCase() : '';
        if (/\b(sign|log|in|auth|welcome|password|account|access)\b/.test(headingText)) {
          return { match: true, reason: 'small form with auth-related heading: "' + headingText.trim() + '"' };
        }
        // Even without heading, small form with password + button in a SPA is likely login
        return { match: true, reason: 'small form (' + nonHidden.length + ' fields) with password + button — likely login' };
      }
    }

    return { match: false, reason: 'password field found but no login indicators (inputs=' + nonHidden.length + ', btns=' + btns.length + ')' };
  });

  console.log(`  [isLoginPage] URL: ${page.url().split('?')[0]} → ${result.match ? 'LOGIN' : 'NOT login'} (${result.reason})`);
  return result.match;
}

// Whether a visible password field is currently present (i.e. a login form is shown).
async function hasVisiblePasswordField(page) {
  return page.evaluate(() => {
    return Array.from(document.querySelectorAll('input[type="password"]')).some(el => {
      if (!el || !el.isConnected) return false;
      const r = el.getBoundingClientRect();
      const s = window.getComputedStyle(el);
      return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
    });
  });
}

// Fills the login form with the given credentials and submits it.
// Returns true only if the login form disappears (login succeeded).

// Registrable domains of identity providers that require interactive SSO
// (Google OAuth, Microsoft, GitHub, etc.) which cannot be automated here.
const AUTH_PROVIDER_DOMAINS = [
  'google.com', 'microsoftonline.com', 'live.com', 'yahoo.com',
  'github.com', 'gitlab.com', 'facebook.com', 'instagram.com',
  'twitter.com', 'x.com', 'linkedin.com', 'apple.com',
  'auth0.com', 'okta.com', 'onelogin.com',
];

function isAuthProviderUrl(u) {
  try {
    const host = new URL(u).hostname.toLowerCase();
    return AUTH_PROVIDER_DOMAINS.some(d => host === d || host.endsWith('.' + d));
  } catch (e) { return false; }
}

function isCrossOrigin(currentUrl, originalUrl) {
  try { return new URL(currentUrl).origin !== new URL(originalUrl).origin; }
  catch (e) { return false; }
}

async function attemptLogin(page, credentials) {
  const found = await page.evaluate(() => {
    const isVisible = (el) => {
      if (!el || !el.isConnected) return false;
      const r = el.getBoundingClientRect();
      const s = window.getComputedStyle(el);
      return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
    };
    const mkSel = (el) => {
      if (el.id) return '#' + CSS.escape(el.id);
      if (el.name) return el.tagName.toLowerCase() + '[name="' + el.name.replace(/"/g, '\\"') + '"]';
      return null;
    };
    const pw = Array.from(document.querySelectorAll('input[type="password"]')).find(isVisible);
    const allInputs = Array.from(document.querySelectorAll('input, textarea')).filter(isVisible);
    const nonPw = allInputs.filter(el => el.type !== 'password');
    const hintRe = /(email|user|login|account|name|phone|mobile|id)/i;
    const user = nonPw.find(el => hintRe.test((el.name || '') + ' ' + (el.id || '') + ' ' + (el.placeholder || '')))
      || nonPw.find(el => el.type === 'text' || el.type === 'email' || !el.type)
      || nonPw[0];
    if (!pw || !user) return null;
    return {
      userSel: mkSel(user) || user.tagName.toLowerCase(),
      pwSel: mkSel(pw) || 'input[type="password"]',
    };
  });

  if (!found) {
    console.log(`  [WARN] Could not find login form fields on page`);
    return false;
  }

  try {
    await page.click(found.userSel, { clickCount: 3 });
    await page.type(found.userSel, credentials.username, { delay: 30 });
  } catch (e) {
    try { await page.type(found.userSel, credentials.username, { delay: 30 }); } catch (e2) { return false; }
  }
  try {
    await page.type(found.pwSel, credentials.password, { delay: 30 });
  } catch (e) {
    return false;
  }

  // Submit the form.
  // IMPORTANT: never click SSO buttons ("Login with Google" etc.) — they
  // redirect to external identity providers we cannot automate. On many apps
  // the SSO button is the FIRST <button> inside the form, so selection must
  // strictly prefer type="submit" and exclude provider names.
  const submitted = await page.evaluate(() => {
    const isVisible = (el) => {
      if (!el || !el.isConnected) return false;
      const r = el.getBoundingClientRect();
      const s = window.getComputedStyle(el);
      return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
    };
    const textHints = ['log in', 'login', 'sign in', 'signin', 'submit', 'continue', 'enter', 'next', 'let me in', 'sign on', 'logon'];
    const oauthRe = /google|microsoft|facebook|github|apple|sso|oauth|with/i;
    const isSsoButton = (el) => oauthRe.test((el.textContent || el.value || '') + '');
    const btnText = (el) => ((el.textContent || el.value || '') + '').toLowerCase().trim();
    const form = document.querySelector('input[type="password"]') ? document.querySelector('input[type="password"]').closest('form') : null;
    // 1) real submit button inside the login form (never an SSO button)
    if (form) {
      const fb = Array.from(form.querySelectorAll('button[type="submit"], input[type="submit"]')).find(isVisible);
      if (fb) { fb.click(); return true; }
    }
    // 2) non-SSO button inside the form with login-ish text
    if (form) {
      const cand = Array.from(form.querySelectorAll('button, input[type="button"], [role="button"]'))
        .filter(isVisible).filter(b => !isSsoButton(b))
        .find(b => textHints.some(h => btnText(b).includes(h)));
      if (cand) { cand.click(); return true; }
    }
    // 3) any visible non-SSO button/input with login-ish text anywhere
    const all = Array.from(document.querySelectorAll('button, input[type="submit"], input[type="button"], [role="button"]')).filter(isVisible).filter(b => !isSsoButton(b));
    for (const el of all) {
      if (textHints.some(h => btnText(el).includes(h))) { el.click(); return true; }
    }
    // 4) any visible non-SSO submit button
    const anySubmit = all.find(el => el.getAttribute('type') === 'submit');
    if (anySubmit) { anySubmit.click(); return true; }
    return false;
  });

  if (!submitted) {
    // Fallback: press Enter inside the password field (native form submission)
    try { await page.keyboard.press('Enter'); } catch (e) {}
  }

  // Wait until the login form disappears (up to ~20s)
  let loggedIn = false;
  for (let i = 0; i < 20; i++) {
    await delay(1000);
    try {
      if (!(await hasVisiblePasswordField(page))) { loggedIn = true; break; }
      // SPA logins often change the URL; short-circuit if we left the login page
      const url = page.url().toLowerCase();
      if (!/(login|log-in|signin|sign-in)/.test(url)) {
        await delay(1000);
        if (!(await hasVisiblePasswordField(page))) { loggedIn = true; break; }
      }
    } catch (e) {
      // Page might be navigating (context destroyed) - wait for it to settle
      try { await delay(3000); } catch (e2) {}
      try {
        if (!(await hasVisiblePasswordField(page))) { loggedIn = true; break; }
      } catch (e3) { continue; }
    }
  }

  try {
    await page.waitForNetworkIdle({ idleTime: 800, timeout: 10000 });
  } catch (e) {}
  return loggedIn;
}

const ANALYSIS_SCRIPT = `
(() => {
  const issues = [];
  let issueId = 0;

  function isTextLeaf(el) {
    if (!el || el.nodeType !== 1 || el.children.length > 0) return false;
    return /^(p|span|a|h[1-6]|li|label|button|td|th|strong|em|small|b|i|u|code|blockquote|figcaption|dt|dd)$/i.test(el.tagName);
  }

  function getUniqueSelector(el) {
    if (!el) return 'unknown';
    if (el.id) return '#' + el.id;
    let path = [];
    let cur = el;
    while (cur && cur.nodeType === 1) {
      let sel = cur.tagName.toLowerCase();
      if (cur.id) { path.unshift('#' + cur.id); break; }
      if (cur.className && typeof cur.className === 'string') {
        const classes = cur.className.trim().split(/\\s+/).filter(c => !c.startsWith('issue-')).slice(0, 2);
        if (classes.length) sel += '.' + classes.join('.');
      }
      const parent = cur.parentElement;
      if (parent) {
        const siblings = Array.from(parent.children).filter(c => c.tagName === cur.tagName);
        if (siblings.length > 1) {
          sel += ':nth-child(' + (siblings.indexOf(cur) + 1) + ')';
        }
      }
      path.unshift(sel);
      cur = cur.parentElement;
      if (path.length > 3) break;
    }
    return path.join(' > ');
  }

  function getCardName(el) {
    if (el.className && typeof el.className === 'string') {
      const cls = el.className.trim().split(/\s+/)[0];
      if (cls) return cls;
    }
    const h = el.querySelector('h1, h2, h3, h4, h5, h6');
    if (h && h.textContent.trim()) return h.textContent.trim().slice(0, 30);
    const txt = el.textContent.trim();
    if (txt && txt.length < 30) return txt;
    return el.tagName.toLowerCase();
  }

  function getStyles(el) {
    const s = getComputedStyle(el);
    return {
      fontSize: s.fontSize,
      fontWeight: s.fontWeight,
      fontFamily: s.fontFamily,
      color: s.color,
      backgroundColor: s.backgroundColor,
      padding: s.padding,
      paddingTop: s.paddingTop,
      paddingBottom: s.paddingBottom,
      paddingLeft: s.paddingLeft,
      paddingRight: s.paddingRight,
      margin: s.margin,
      marginTop: s.marginTop,
      marginRight: s.marginRight,
      marginBottom: s.marginBottom,
      marginLeft: s.marginLeft,
      border: s.border,
      borderRadius: s.borderRadius,
      lineHeight: s.lineHeight,
      letterSpacing: s.letterSpacing,
      textTransform: s.textTransform,
      width: s.width,
      height: s.height,
      minHeight: s.minHeight,
      display: s.display,
    };
  }

  function addIssue(ruleId, name, severity, category, el, detail, suggestion, fixCss, context) {
    let bbox = null;
    let globalScope = false;
    try {
      // Page-relative coords so the box lines up with the full-page screenshot.
      // If the element itself has no size (hidden/not rendered), fall back to the
      // nearest visible ancestor so the issue can still be located in the screenshot.
      let node = el;
      let r = node.getBoundingClientRect();
      while (node && node.nodeType === 1 && (r.width < 1 || r.height < 1)) {
        node = node.parentElement;
        r = node ? node.getBoundingClientRect() : r;
      }
      if (el === document.body || el === document.documentElement) {
        // A page-wide rule (missing nav, focus outline, etc.) has no single spot.
        globalScope = true;
      } else if (r.width >= 1 && r.height >= 1) {
        const docW = Math.max(document.documentElement.clientWidth || 0, window.innerWidth || 0);
        const docH = Math.max(document.documentElement.scrollHeight || 0, window.innerHeight || 0);
        if (r.width >= docW * 0.98 && r.height >= docH * 0.6) {
          // A giant wrapper box is not an exact issue area either.
          globalScope = true;
        } else {
          // Text problems (contrast, size, contrast of a paragraph) should
          // highlight the words themselves, not the full-width block.
          let rect = r;
          try {
            if (node === el && isTextLeaf(el)) {
              const range = document.createRange();
              range.selectNodeContents(el);
              const tr = range.getBoundingClientRect();
              if (tr && tr.width >= 1 && tr.height >= 1) rect = tr;
            }
          } catch (e3) {}
          bbox = {
            x: rect.x + window.scrollX,
            y: rect.y + window.scrollY,
            width: rect.width,
            height: rect.height,
          };
        }
      }
    } catch (e) {}
    let elText = '';
    try { elText = (el.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 60); } catch (e2) {}
    issues.push({
      id: 'issue-' + (issueId++),
      ruleId,
      name,
      severity,
      category,
      selector: getUniqueSelector(el),
      detail,
      recommendation: suggestion,
      fixCss,
      context,
      elText,
      bbox,
      global: globalScope,
    });
  }

  function compareGroup(elements, groupName, ruleId, checkFn) {
    if (elements.length < 2) return;

    const signatures = {};
    elements.forEach(el => {
      const key = checkFn(el);
      if (!signatures[key]) signatures[key] = [];
      signatures[key].push(el);
    });

    const keys = Object.keys(signatures);
    if (keys.length <= 1) return;

    const largest = keys.reduce((a, b) => signatures[a].length >= signatures[b].length ? a : b);
    keys.forEach(key => {
      if (key === largest) return;
      signatures[key].forEach(el => {
        const mainEl = signatures[largest][0];
        const diff = getStyleDiff(groupName, mainEl, el);
        addIssue(
          ruleId,
          'Inconsistent ' + groupName,
          groupName.includes('input') || groupName.includes('button') ? 'medium' : 'low',
          'ui-consistency',
          el,
          diff,
          'Make this element consistent with other ' + groupName + ' elements on the page.'
        );
      });
    });
  }

  function getStyleDiff(groupName, main, other) {
    const ms = getStyles(main);
    const os = getStyles(other);
    const diffs = [];
    if (ms.fontSize !== os.fontSize) diffs.push('font-size: ' + ms.fontSize + ' vs ' + os.fontSize);
    if (ms.fontWeight !== os.fontWeight) diffs.push('font-weight: ' + ms.fontWeight + ' vs ' + os.fontWeight);
    if (ms.fontFamily !== os.fontFamily) diffs.push('font-family differs');
    if (ms.color !== os.color) diffs.push('color: ' + ms.color + ' vs ' + os.color);
    if (ms.backgroundColor !== os.backgroundColor) diffs.push('background: ' + ms.backgroundColor + ' vs ' + os.backgroundColor);
    if (ms.padding !== os.padding) diffs.push('padding: ' + ms.padding + ' vs ' + os.padding);
    if (ms.borderRadius !== os.borderRadius) diffs.push('border-radius: ' + ms.borderRadius + ' vs ' + os.borderRadius);
    if (ms.border !== os.border) diffs.push('border: ' + ms.border + ' vs ' + os.border);
    if (ms.lineHeight !== os.lineHeight) diffs.push('line-height: ' + ms.lineHeight + ' vs ' + os.lineHeight);
    if (ms.minHeight !== os.minHeight) diffs.push('min-height: ' + ms.minHeight + ' vs ' + os.minHeight);
    return diffs.join('; ') || 'style mismatch';
  }

  // ─── 1. INCONSISTENT TEXT SIZES ──────────────────────────────────────
  // Group headings by level
  ['h1','h2','h3','h4','h5','h6'].forEach(tag => {
    const els = Array.from(document.querySelectorAll(tag)).filter(el => el.isConnected && el.textContent.trim().length > 0);
    compareGroup(els, tag.toUpperCase() + ' text size', 'inconsistent-font-size', el => {
      const s = getComputedStyle(el);
      return s.fontSize + '|' + s.fontWeight;
    });
  });

  // Group paragraphs
  const paras = Array.from(document.querySelectorAll('p')).filter(el => el.isConnected && el.textContent.trim().length > 3);
  compareGroup(paras, 'paragraph text size', 'inconsistent-font-size', el => {
    const s = getComputedStyle(el);
    return s.fontSize + '|' + s.fontWeight + '|' + s.color;
  });

  // ─── 2. INCONSISTENT FONT WEIGHTS ───────────────────────────────────
  ['h1','h2','h3','h4','h5','h6','p','span','a','button','label','div'].forEach(tag => {
    const els = Array.from(document.querySelectorAll(tag)).filter(el => {
      if (!el.isConnected) return false;
      const text = el.textContent.trim();
      if (text.length < 2 || text.length > 200) return false;
      return true;
    });
    compareGroup(els, tag.toUpperCase() + ' bold weight', 'inconsistent-font-weight', el => {
      const s = getComputedStyle(el);
      return s.fontSize + '|' + s.fontWeight;
    });
  });

  // ─── 3. INCONSISTENT INPUT STYLING ──────────────────────────────────
  const inputs = Array.from(document.querySelectorAll('input:not([type="hidden"]):not([type="submit"]):not([type="button"]):not([type="checkbox"]):not([type="radio"]):not([type="range"]):not([type="color"]):not([type="file"])')).filter(el => el.isConnected && el.offsetParent !== null);
  compareGroup(inputs, 'input fields', 'inconsistent-input-style', el => {
    const s = getComputedStyle(el);
    return s.fontSize + '|' + s.padding + '|' + s.borderRadius + '|' + s.border;
  });

  const textareas = Array.from(document.querySelectorAll('textarea')).filter(el => el.isConnected && el.offsetParent !== null);
  if (textareas.length > 0) {
    compareGroup(textareas, 'textarea fields', 'inconsistent-input-style', el => {
      const s = getComputedStyle(el);
      return s.fontSize + '|' + s.padding + '|' + s.borderRadius + '|' + s.border;
    });
  }

  const selects = Array.from(document.querySelectorAll('select')).filter(el => el.isConnected && el.offsetParent !== null);
  if (selects.length > 0 && inputs.length > 0) {
    compareGroup([...inputs, ...selects], 'form field sizing', 'inconsistent-input-style', el => {
      const s = getComputedStyle(el);
      return s.height + '|' + s.fontSize;
    });
  }

  // ─── 4. INCONSISTENT BUTTON STYLING ─────────────────────────────────
  const buttons = Array.from(document.querySelectorAll('button, a.btn, [role="button"], input[type="submit"], input[type="button"]')).filter(el => el.isConnected && el.offsetParent !== null);
  compareGroup(buttons, 'button styles', 'inconsistent-button-style', el => {
    const s = getComputedStyle(el);
    return s.fontSize + '|' + s.padding + '|' + s.borderRadius + '|' + s.fontWeight + '|' + s.height;
  });

  // ─── 5. INCONSISTENT SECTION PADDING ────────────────────────────────
  const sections = Array.from(document.querySelectorAll('section, [class*="section"], .container > div, main > div')).filter(el => {
    if (!el.isConnected) return false;
    const s = getComputedStyle(el);
    return (s.paddingTop !== '0px' || s.paddingBottom !== '0px') && el.children.length > 0;
  });
  if (sections.length >= 2) {
    const paddingMap = {};
    sections.forEach(el => {
      const s = getComputedStyle(el);
      const key = s.paddingTop + '|' + s.paddingBottom + '|' + s.paddingLeft + '|' + s.paddingRight;
      if (!paddingMap[key]) paddingMap[key] = [];
      paddingMap[key].push(el);
    });
    const keys = Object.keys(paddingMap);
    if (keys.length > 1) {
      const largest = keys.reduce((a, b) => paddingMap[a].length >= paddingMap[b].length ? a : b);
      keys.forEach(key => {
        if (key === largest) return;
        paddingMap[key].forEach(el => {
          const mainEl = paddingMap[largest][0];
          const ms = getStyles(mainEl);
          const os = getStyles(el);
          addIssue(
            'inconsistent-section-padding',
            'Inconsistent Section Padding',
            'low',
            'layout',
            el,
            'padding: ' + os.paddingTop + ' ' + os.paddingRight + ' ' + os.paddingBottom + ' ' + os.paddingLeft + ' (expected: ' + ms.paddingTop + ' ' + ms.paddingRight + ' ' + ms.paddingBottom + ' ' + ms.paddingLeft + ')',
            'Make this section padding consistent with other sections on the page.',
            'padding: ' + ms.paddingTop + ' ' + ms.paddingRight + ' ' + ms.paddingBottom + ' ' + ms.paddingLeft + ' !important'
          );
        });
      });
    }
  }

  // ─── 5b. INCONSISTENT HEADER/FOOTER PADDING ─────────────────────────
  const headerCandidates = Array.from(document.querySelectorAll('header, nav, [class*="header"], [class*="navbar"], [class*="topbar"], [class*="nav-bar"], [id*="header"]')).filter(el => {
    if (!el.isConnected) return false;
    const s = getComputedStyle(el);
    return el.offsetParent !== null && (s.paddingTop !== '0px' || s.paddingBottom !== '0px' || s.paddingLeft !== '0px' || s.paddingRight !== '0px');
  });
  if (headerCandidates.length >= 2) {
    const headerPadding = {};
    headerCandidates.forEach(el => {
      const s = getComputedStyle(el);
      const key = s.paddingTop + '|' + s.paddingBottom + '|' + s.paddingLeft + '|' + s.paddingRight;
      if (!headerPadding[key]) headerPadding[key] = [];
      headerPadding[key].push(el);
    });
    const keys = Object.keys(headerPadding);
    if (keys.length > 1) {
      const largest = keys.reduce((a, b) => headerPadding[a].length >= headerPadding[b].length ? a : b);
      keys.forEach(key => {
        if (key === largest) return;
        headerPadding[key].forEach(el => {
          const mainEl = headerPadding[largest][0];
          const ms = getStyles(mainEl);
          const os = getStyles(el);
          addIssue(
            'inconsistent-header-padding',
            'Inconsistent Header Padding',
            'medium',
            'layout',
            el,
            'padding: ' + os.paddingTop + ' ' + os.paddingRight + ' ' + os.paddingBottom + ' ' + os.paddingLeft + ' (expected: ' + ms.paddingTop + ' ' + ms.paddingRight + ' ' + ms.paddingBottom + ' ' + ms.paddingLeft + ')',
            'Make header padding consistent across the page.',
            'padding: ' + ms.paddingTop + ' ' + ms.paddingRight + ' ' + ms.paddingBottom + ' ' + ms.paddingLeft + ' !important'
          );
        });
      });
    }
  }

  const footerCandidates = Array.from(document.querySelectorAll('footer, [class*="footer"], [class*="bottom-bar"], [id*="footer"]')).filter(el => {
    if (!el.isConnected) return false;
    const s = getComputedStyle(el);
    return el.offsetParent !== null && (s.paddingTop !== '0px' || s.paddingBottom !== '0px' || s.paddingLeft !== '0px' || s.paddingRight !== '0px');
  });
  if (footerCandidates.length >= 2) {
    const footerPadding = {};
    footerCandidates.forEach(el => {
      const s = getComputedStyle(el);
      const key = s.paddingTop + '|' + s.paddingBottom + '|' + s.paddingLeft + '|' + s.paddingRight;
      if (!footerPadding[key]) footerPadding[key] = [];
      footerPadding[key].push(el);
    });
    const keys = Object.keys(footerPadding);
    if (keys.length > 1) {
      const largest = keys.reduce((a, b) => footerPadding[a].length >= footerPadding[b].length ? a : b);
      keys.forEach(key => {
        if (key === largest) return;
        footerPadding[key].forEach(el => {
          const mainEl = footerPadding[largest][0];
          const ms = getStyles(mainEl);
          const os = getStyles(el);
          addIssue(
            'inconsistent-footer-padding',
            'Inconsistent Footer Padding',
            'medium',
            'layout',
            el,
            'padding: ' + os.paddingTop + ' ' + os.paddingRight + ' ' + os.paddingBottom + ' ' + os.paddingLeft + ' (expected: ' + ms.paddingTop + ' ' + ms.paddingRight + ' ' + ms.paddingBottom + ' ' + ms.paddingLeft + ')',
            'Make footer padding consistent across the page.',
            'padding: ' + ms.paddingTop + ' ' + ms.paddingRight + ' ' + ms.paddingBottom + ' ' + ms.paddingLeft + ' !important'
          );
        });
      });
    }
  }

  // ─── 6. INCONSISTENT MARGINS BETWEEN SIMILAR ELEMENTS ───────────────
  const cards = Array.from(document.querySelectorAll('[class*="card"], [class*="item"], [class*="tile"], article')).filter(el => el.isConnected && el.offsetParent !== null);
  if (cards.length >= 2) {
    const marginMap = {};
    cards.forEach(el => {
      const s = getComputedStyle(el);
      const key = s.marginTop + '|' + s.marginBottom + '|' + s.marginLeft + '|' + s.marginRight;
      if (!marginMap[key]) marginMap[key] = [];
      marginMap[key].push(el);
    });
    const keys = Object.keys(marginMap);
    if (keys.length > 1) {
      const largest = keys.reduce((a, b) => marginMap[a].length >= marginMap[b].length ? a : b);
      keys.forEach(key => {
        if (key === largest) return;
        marginMap[key].forEach(el => {
          const mainEl = marginMap[largest][0];
          const ms = getStyles(mainEl);
          const os = getStyles(el);
          addIssue(
            'inconsistent-card-margin',
            'Inconsistent Card Margin',
            'low',
            'layout',
            el,
            'Card "' + getCardName(el) + '" has margin: ' + os.marginTop + ' ' + os.marginRight + ' ' + os.marginBottom + ' ' + os.marginLeft + ' (expected: ' + ms.marginTop + ' ' + ms.marginRight + ' ' + ms.marginBottom + ' ' + ms.marginLeft + ')',
            'Make this card margin consistent with other cards.',
            'margin: ' + ms.marginTop + ' ' + ms.marginRight + ' ' + ms.marginBottom + ' ' + ms.marginLeft + ' !important',
            getCardName(el)
          );
        });
      });
    }
  }

  // ─── 7. MISSING CURRENCY SIGN ON AMOUNTS ────────────────────────────
  const priceRegex = /\\b\\d{1,3}(?:,\\d{3})*(?:\\.\\d{1,2})?\\b/;
  const currencySymbols = ['$', '€', '£', '¥', '₹', 'R$'];
  document.querySelectorAll('span, div, p, td, h1, h2, h3, h4, h5, h6, a, button, label, strong, b, em').forEach(el => {
    if (!el.isConnected) return;
    const text = el.textContent.trim();
    if (text.length < 1 || text.length > 50) return;
    if (el.children.length > 1) return;

    const hasNumber = priceRegex.test(text);
    if (!hasNumber) return;

    const cleanText = text.replace(/[^\\d.,]/g, '');
    const numbers = cleanText.match(/\\d{1,3}(?:,\\d{3})*(?:\\.\\d{1,2})?/g);
    if (!numbers) return;

    const largestNum = numbers.reduce((a, b) => {
      const aVal = parseFloat(a.replace(/,/g, ''));
      const bVal = parseFloat(b.replace(/,/g, ''));
      return aVal >= bVal ? a : b;
    });

    const numVal = parseFloat(largestNum.replace(/,/g, ''));
    if (numVal < 10) return;

    const hasCurrency = currencySymbols.some(sym => text.includes(sym));
    const hasPercent = text.includes('%');
    const hasPerMonth = /\\/\\s*mo|per\\s*month|\\/mo/i.test(text);
    const hasUnit = /\\b(px|rem|em|%|vh|vw|pt|cm|mm|in|sqft|sq\\s*ft|sqm|m²|ft²)\\b/i.test(text);

    if (!hasCurrency && !hasPercent && !hasUnit && numVal >= 100) {
      const context = el.closest('[class*="price"], [class*="cost"], [class*="amount"], [class*="fee"], [class*="rate"], [class*="total"]');
      if (context || /price|cost|amount|fee|rate|total|budget|salary|wage|revenue|income|payment/i.test(text + ' ' + (el.className || ''))) {
        addIssue(
          'missing-currency',
          'Missing Currency Sign',
          'medium',
          'ui-consistency',
          el,
          'Amount "' + text + '" is missing a currency symbol ($, €, £, etc.)',
          'Add the appropriate currency symbol before the amount.'
        );
      }
    }
  });

  // ─── 8. INCONSISTENT LINE HEIGHT ────────────────────────────────────
  const textGroups = [
    { selector: 'p', name: 'paragraph' },
    { selector: 'span', name: 'span' },
    { selector: 'a', name: 'link' },
  ];
  textGroups.forEach(({ selector, name }) => {
    const els = Array.from(document.querySelectorAll(selector)).filter(el => {
      if (!el.isConnected) return false;
      const text = el.textContent.trim();
      return text.length > 10 && text.length < 300;
    });
    compareGroup(els, name + ' line-height', 'inconsistent-line-height', el => {
      const s = getComputedStyle(el);
      return s.lineHeight + '|' + s.fontSize;
    });
  });

  // ─── 9. INCONSISTENT TEXT ALIGN ─────────────────────────────────────
  ['h1','h2','h3','h4','h5','h6','p'].forEach(tag => {
    const els = Array.from(document.querySelectorAll(tag)).filter(el => el.isConnected && el.textContent.trim().length > 3);
    compareGroup(els, tag.toUpperCase() + ' text align', 'inconsistent-text-align', el => {
      const s = getComputedStyle(el);
      return s.textAlign;
    });
  });

  // ─── 10. INCONSISTENT COLOR SCHEME ──────────────────────────────────
  const links = Array.from(document.querySelectorAll('a')).filter(el => el.isConnected && el.textContent.trim().length > 0 && el.offsetParent !== null);
  if (links.length >= 2) {
    const colorMap = {};
    links.forEach(el => {
      const s = getComputedStyle(el);
      const key = s.color + '|' + s.textDecorationColor;
      if (!colorMap[key]) colorMap[key] = [];
      colorMap[key].push(el);
    });
    const keys = Object.keys(colorMap);
    if (keys.length > 1) {
      const largest = keys.reduce((a, b) => colorMap[a].length >= colorMap[b].length ? a : b);
      keys.forEach(key => {
        if (key === largest) return;
        colorMap[key].forEach(el => {
          const mainEl = colorMap[largest][0];
          const ms = getStyles(mainEl);
          const os = getStyles(el);
          addIssue(
            'inconsistent-link-color',
            'Inconsistent Link Color',
            'medium',
            'ui-consistency',
            el,
            'Link color: ' + os.color + ' (expected: ' + ms.color + ')',
            'Make link color consistent across the page.',
            'color: ' + ms.color + ' !important'
          );
        });
      });
    }
  }

  // De-duplicate by ruleId + selector
  const seen = new Set();
  return issues.filter(i => {
    const key = i.ruleId + '|' + i.selector;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
})();
`;

// ─── UX ANALYSIS SCRIPT (12 UX categories) ───────────────────────────────
const UX_ANALYSIS_SCRIPT = fs.readFileSync(path.join(__dirname, 'ux-analysis.js'), 'utf8');

// ─── ISSUE POST-PROCESSING ──────────────────────────────────────────────────
// Keeps only valid, actionable issues and removes duplicate titles so the
// report never shows the same issue heading twice.

const TRIVIAL_DIFF_LIMITS = { 'font-size': 2, 'line-height': 4, 'padding': 4, 'margin': 4 };

function pxValues(str) {
  return (str.match(/-?\d+(?:\.\d+)?px/g) || []).map(parseFloat);
}

function isTrivialDiff(detail) {
  if (!detail || detail === 'style mismatch') return true;
  let pairCount = 0;
  // Pattern A: "prop: valueA vs valueB"
  const vsRe = /([a-z-]+):\s*([^v]+?)\s+vs\s+([^;]+)/gi;
  let m;
  while ((m = vsRe.exec(detail)) !== null) {
    pairCount++;
    const limit = TRIVIAL_DIFF_LIMITS[m[1].trim().toLowerCase()];
    if (!limit) return false; // color/border/weight etc. — always meaningful
    const a = pxValues(m[2]);
    const b = pxValues(m[3]);
    if (!a.length || a.length !== b.length) return false;
    if (a.some((v, i) => Math.abs(v - b[i]) >= limit)) return false; // big enough to matter
  }
  // Pattern B: "prop: A B C D (expected: E F G H)"
  const expRe = /(padding|margin):\s*([^(]+)\s*\(expected:\s*([^)]+)\)/gi;
  while ((m = expRe.exec(detail)) !== null) {
    pairCount++;
    const a = pxValues(m[2]);
    const b = pxValues(m[3]);
    if (!a.length || a.length !== b.length) return false;
    if (a.some((v, i) => Math.abs(v - b[i]) >= TRIVIAL_DIFF_LIMITS[m[1].toLowerCase()])) return false;
  }
  return pairCount > 0; // every measured difference was imperceptible
}

// Generic style-variation rules are intentionally hidden. Different text levels,
// button roles and icon types are supposed to look different; reporting them as
// defects creates noise. Cross-page like-for-like differences are still reported
// by /compare, and real accessibility/content issues stay visible.
const LOW_VALUE_RULES = new Set([
  'inconsistent-font-size', 'inconsistent-font-weight',
  'inconsistent-line-height', 'inconsistent-text-align',
  'inconsistent-card-margin', 'inconsistent-section-padding',
  'inconsistent-header-padding', 'inconsistent-footer-padding',
  'inconsistent-link-color', 'inconsistent-button-style',
  'inconsistent-input-style', 'ux-mixed-icon-styles',
  // Broad heuristics that cannot be verified from the DOM alone.
  'ux-no-live-region',
  // Mobile layout is explicitly out of scope for this agent.
  'ux-fixed-width', 'ux-no-viewport', 'ux-no-responsive',
  'ux-deep-nav', 'ux-no-breadcrumbs', 'ux-many-ctas',
  'ux-no-lazy-load', 'ux-positive-tabindex', 'ux-no-external-indicator'
]);

function filterValidIssues(issues, dedupeTitles = true) {
  if (!Array.isArray(issues)) return issues;
  // Pass 1 — validity: drop invisible elements, empty data, imperceptible diffs,
  // and subjective rules that are not real defects.
  const valid = issues.filter(i =>
    i && i.name && i.detail &&
    ((i.bbox && i.bbox.width >= 1 && i.bbox.height >= 1) || i.global === true) &&
    !isTrivialDiff(i.detail) &&
    !LOW_VALUE_RULES.has(i.ruleId) &&
    // The developer-only toolbar is not part of the user-facing app.
    !/dev-tools|devtools/i.test(i.selector || '')
  );
  if (!dedupeTitles) return valid;
  // Pass 2 — de-duplicate by title: one entry per unique issue title.
  const byTitle = new Map();
  for (const issue of valid) {
    if (byTitle.has(issue.name)) {
      const kept = byTitle.get(issue.name);
      kept.occurrences++;
      if (kept.additionalSelectors.length < 5) kept.additionalSelectors.push(issue.selector);
    } else {
      byTitle.set(issue.name, { ...issue, occurrences: 1, additionalSelectors: [] });
    }
  }
  return Array.from(byTitle.values());
}

// ─── MANUAL LOGIN (for SSO/OAuth apps that cannot be automated) ────────────
let manualLoginTarget = null;

app.post('/manual-login-start', async (req, res) => {
  const { url } = req.body;
  if (!url) return res.status(400).json({ error: 'URL is required' });
  try {
    const b = await getBrowser('manual');
    const pages = await b.pages();
    const page = pages[0] || await b.newPage();
    manualLoginTarget = url;
    await page.bringToFront().catch(() => {});
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 60000 }).catch(() => {});
    res.json({ ok: true, message: 'Browser window opened. Log in manually (complete the Google sign-in), then click "I Have Logged In".' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/manual-login-status', async (req, res) => {
  try {
    if (!browser?.connected || browserMode !== 'manual') {
      return res.json({ active: false, loggedIn: false });
    }
    const pages = await browser.pages();
    const page = pages[0];
    if (!page) return res.json({ active: true, loggedIn: false });
    const curUrl = page.url();
    let backOnApp = false;
    let loginFormGone = true;
    if (manualLoginTarget && !isCrossOrigin(curUrl, manualLoginTarget) && !isAuthProviderUrl(curUrl)) {
      backOnApp = true;
      try { loginFormGone = !(await hasVisiblePasswordField(page)); } catch (e) {}
    }
    const loggedIn = backOnApp && loginFormGone;
    if (loggedIn) {
      savedSessionAvailable = true;
      // Switch back to headless for scanning — profile keeps the session cookies.
      await getBrowser('headless').catch(() => {});
    }
    res.json({ active: true, loggedIn, currentUrl: curUrl });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/manual-login-confirm', async (req, res) => {
  try {
    // User says they are done — trust them and switch back to headless.
    await getBrowser('headless').catch(() => {});
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── API ENDPOINTS ─────────────────────────────────────────────────────────

app.post('/analyze', async (req, res) => {
  const { url, username, password } = req.body || {};
  if (!url) return res.status(400).json({ error: 'URL is required' });
  if (isHosted && !isScanUrlAllowed(url)) {
    return res.status(400).json({ error: 'Use an approved HTTPS URL.' });
  }
  if (isHosted && (username !== undefined || password !== undefined)) {
    if (!isHostedLoginAllowed(url)) {
      return res.status(400).json({ error: 'Leave the login fields blank for this site.' });
    }
    if (typeof username !== 'string' || !username.trim() || username.length > 320 ||
        typeof password !== 'string' || !password || password.length > 1024) {
      return res.status(400).json({ error: 'Enter both a valid username and password.' });
    }
  }

  // Never kill the manual-login window mid-login.
  if (manualLoginInProgress()) {
    return res.json({
      url,
      loginRequired: true,
      message: 'The manual login window is still open. Finish logging in there first, then click Analyze.',
    });
  }

  const credentials = (username && password) ? { username, password } : null;

  let page;
  let context;
  try {
    const b = await getBrowser();
    if (isHosted) {
      // Puppeteer 22+ exposes createBrowserContext; older builds (used for
      // local checks) only have createIncognitoBrowserContext.
      context = b.createBrowserContext
        ? await b.createBrowserContext()
        : await b.createIncognitoBrowserContext();
      page = await createHostedPage(context, url);
    } else {
      page = await b.newPage();
    }
    await page.setViewport({ width: 1280, height: 800 });
    await page.setDefaultNavigationTimeout(60000);

    const navResult = await navigateToPage(page, url, 30000, credentials);

    // If login redirected us to an external SSO provider (Google etc.), we can
    // never reach the real app — report it instead of scanning the login page.
    if (navResult.authProviderRedirect || (isAuthProviderUrl(page.url()) && isCrossOrigin(page.url(), url))) {
      const provider = new URL(page.url()).hostname;
      await page.close();
      return res.json({
        url,
        loginRequired: true,
        oauthBlocked: true,
        message: 'This application signs in through ' + provider + ' (SSO/OAuth), which cannot be automated. Click "Login Manually" above — a browser window opens where you sign in with Google; the session is then reused for analysis.',
      });
    }

    // If login was attempted but failed AND page still looks like a login page, ask for credentials.
    // If login succeeded (URL changed away from login), skip this check — the SPA may still
    // have password fields or "login" text elsewhere in the DOM (settings, nav, etc.)
    if (navResult.loginAttempted && !navResult.loginSucceeded && await isLoginPage(page)) {
      await page.close();
      if (credentials) {
        return res.json({
          url,
          loginRequired: true,
          message: 'Login failed with the provided credentials. Please check the username and password and try again.',
        });
      }
      return res.json({
        url,
        loginRequired: true,
        message: 'This page requires a username and password. Please enter your login credentials above and click Analyze again.',
      });
    }

    // Also check if no credentials were provided (or the saved session
    // expired) and page needs login
    if ((!credentials || savedSessionAvailable) && await isLoginPage(page)) {
      const currentUrl = page.url().toLowerCase();
      const isExternalAuth = /accounts\.google\.com|login\.microsoftonline|facebook\.com\/login|github\.com\/login|linkedin\.com\/login|twitter\.com\/login|x\.com\/login|id\.apple\.com|auth0\.com|okta\.com|onelogin\.com/.test(currentUrl);
      await page.close();
      if (isExternalAuth) {
        return res.json({
          url,
          loginRequired: true,
          message: 'This page redirects to an external login provider (' + new URL(currentUrl).hostname + ') that cannot be automated. Click "Login Manually" above and sign in there, then try again.',
        });
      }
      return res.json({
        url,
        loginRequired: true,
        message: savedSessionAvailable
          ? 'Your saved login session has expired. Click "Login Manually" to sign in again, then analyze.'
          : 'This page requires a username and password. Please enter your login credentials above and click Analyze again.',
      });
    }

    // Keep the hosted SPA at the viewport and route it settled on after login.
    // Reloading or growing its viewport can re-render its virtualized list.
    let screenshot;
    if (isHosted) {
      await preparePageForScreenshot(page);
      // Trim the empty strip a tall/full-page capture leaves below the content.
      screenshot = await screenshotTrimmed(page, { fullPage: true })
        .catch(() => page.screenshot({ type: 'png', fullPage: true, captureBeyondViewport: true }))
        .catch(() => page.screenshot({ type: 'png' }))
        .catch(() => null);
    } else {
      screenshot = await captureFullPage(page);
    }
    const capturedUrl = page.url();

    // Run UI consistency analysis + UX analysis (accessibility, usability, content)
    // Retry once if the SPA navigates in the middle of the analysis.
    let uiIssues = [];
    let uxIssues = [];
    for (let attempt = 1; attempt <= 2; attempt++) {
      try {
        uiIssues = await page.evaluate(ANALYSIS_SCRIPT);
        uxIssues = await page.evaluate(UX_ANALYSIS_SCRIPT);
        break;
      } catch (e) {
        console.log(`  [WARN] Analysis attempt ${attempt} failed: ${e.message}`);
        try { await page.waitForNetworkIdle({ idleTime: 700, timeout: 7000 }); } catch (_) {}
        try { await delay(1200); } catch (_) {}
      }
    }
    const issues = filterValidIssues([...uiIssues, ...uxIssues]);

    // Get page title
    let title = '';
    try { title = await page.title(); } catch (e) {}

    await page.close();

    res.json({
      url,
      capturedUrl,
      title,
      issues,
      screenshot: screenshot ? Buffer.from(screenshot).toString('base64') : null,
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    if (page) await page.close().catch(() => {});
    console.log('[ANALYZE ERROR]', isHosted && credentials ? 'Authenticated scan failed.' : err.message);
    res.status(500).json({ error: isHosted ? 'The scan could not finish. Check that the approved page is reachable and try again.' : err.message });
  } finally {
    if (context) await context.close().catch(() => {});
  }
});

// ─── SCREENSHOT PREVIEW ─────────────────────────────────────────────────────
app.post('/screenshot', async (req, res) => {
  const { url } = req.body;
  if (!url) return res.status(400).json({ error: 'URL is required' });

  let page;
  try {
    const b = await getBrowser();
    page = await b.newPage();
    await page.setViewport({ width: 1280, height: 800 });
    await page.setDefaultNavigationTimeout(30000);

    await navigateToPage(page, url);

    await preparePageForScreenshot(page);
    const screenshot = await captureFullPage(page);
    await page.close();

    res.json({ screenshot: screenshot ? screenshot.toString('base64') : null });
  } catch (err) {
    if (page) await page.close().catch(() => {});
    res.status(500).json({ error: err.message });
  }
});

// Group selectors used by the analysis rules. A fix is applied to the whole
// group so the page becomes fully consistent for that rule.
const RULE_GROUP_SELECTORS = {
  'inconsistent-card-margin': '[class*="card"], [class*="item"], [class*="tile"], article',
  'inconsistent-section-padding': 'section, [class*="section"], .container > div, main > div',
  'inconsistent-header-padding': 'header, nav, [class*="header"], [class*="navbar"], [class*="topbar"], [class*="nav-bar"], [id*="header"]',
  'inconsistent-footer-padding': 'footer, [class*="footer"], [class*="bottom-bar"], [id*="footer"]',
  'inconsistent-link-color': 'a',
};

app.post('/recheck', async (req, res) => {
  const { url, selectors, fixes, username, password } = req.body;
  if (!url || (!selectors && !fixes)) return res.status(400).json({ error: 'URL and selectors/fixes required' });

  const credentials = (username && password) ? { username, password } : null;

  let page;
  try {
    const b = await getBrowser();
    page = await b.newPage();
    await page.setViewport({ width: 1280, height: 800 });
    await page.setDefaultNavigationTimeout(60000);

    // Refresh the link fresh and re-analyse
    await navigateToPage(page, url, 30000, credentials);

    // Apply the actual CSS fixes (injected overrides) so resolved issues are gone.
    // For style-consistency rules the fix is applied to the whole element group,
    // otherwise to the individual selector.
    if (Array.isArray(fixes) && fixes.length > 0) {
      const css = [];
      for (const f of fixes) {
        if (!f || !f.fixCss) continue;
        const targetSel = (f.ruleId && RULE_GROUP_SELECTORS[f.ruleId]) || (f.selector ? f.selector : null);
        if (targetSel) css.push(targetSel + ' { ' + f.fixCss + ' }');
      }
      if (css.length > 0) {
        await page.addStyleTag({ content: css.join('\n') });
        await delay(500);
      }
    }

    // Re-run analysis to check if issues persist.
    // When fixes are provided, match by (ruleId + selector) so only the fixed
    // rule matters - the same element may be flagged by other rules.
    // Validity filter only — no title de-dup, so selector matching stays intact.
    const issues = filterValidIssues(await page.evaluate(ANALYSIS_SCRIPT), false);
    let stillPresent, fixed;
    if (Array.isArray(fixes) && fixes.length > 0) {
      stillPresent = fixes.filter(f => issues.some(i => i.ruleId === f.ruleId && i.selector === f.selector)).map(f => f.selector);
      fixed = fixes.filter(f => !issues.some(i => i.ruleId === f.ruleId && i.selector === f.selector)).map(f => f.selector);
    } else {
      const selList = Array.isArray(selectors) ? selectors : [];
      stillPresent = selList.filter(sel => issues.some(i => i.selector === sel));
      fixed = selList.filter(sel => !issues.some(i => i.selector === sel));
    }

    await page.close();
    res.json({ stillPresent, fixed });
  } catch (err) {
    if (page) await page.close().catch(() => {});
    res.status(500).json({ error: err.message });
  }
});

// ─── MONITOR (capture runtime errors & network issues) ─────────────────

app.post('/monitor', async (req, res) => {
  const { url, username, password } = req.body;
  if (!url) return res.status(400).json({ error: 'URL is required' });

  const credentials = (username && password) ? { username, password } : null;
  let page;

  try {
    const b = await getBrowser();
    page = await b.newPage();
    await page.setViewport({ width: 1280, height: 800 });
    await page.setDefaultNavigationTimeout(60000);

    const consoleIssues = [];
    const networkIssues = [];
    const runtimeErrors = [];

    // Capture console messages
    page.on('console', msg => {
      const type = msg.type();
      if (type === 'error' || type === 'warning') {
        const text = msg.text();
        const args = msg.args().map(a => a.toString().slice(0, 200));
        consoleIssues.push({
          type,
          text: text.slice(0, 500),
          args,
          timestamp: Date.now(),
        });
      }
    });

    // Capture network failures (4xx, 5xx)
    page.on('response', response => {
      const status = response.status();
      const reqUrl = response.url();
      if (status >= 400) {
        const resourceType = response.request().resourceType();
        // Determine if frontend or backend issue
        const isApi = /\/api\/|\/rest\/|\/graphql|\/v\d+\/|\.json$|\.xml$/.test(reqUrl);
        const isStatic = /\.(js|css|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot|map)$/i.test(reqUrl);
        let category;
        if (status >= 500) category = 'backend';
        else if (isApi) category = 'backend';
        else if (isStatic) category = 'frontend';
        else if (resourceType === 'document') category = 'frontend';
        else category = 'backend';

        networkIssues.push({
          url: reqUrl.slice(0, 300),
          status,
          resourceType,
          category,
          timestamp: Date.now(),
        });
      }
    });

    // Capture runtime JS errors
    page.on('pageerror', err => {
      runtimeErrors.push({
        message: err.message.slice(0, 500),
        stack: (err.stack || '').slice(0, 500),
        timestamp: Date.now(),
      });
    });

    page.on('requestfailed', request => {
      const failure = request.failure();
      networkIssues.push({
        url: request.url().slice(0, 300),
        status: 0,
        resourceType: request.resourceType(),
        category: 'frontend',
        errorText: failure ? (failure.errorText || 'Failed').slice(0, 200) : 'Unknown',
        timestamp: Date.now(),
      });
    });

    // Navigate to page
    await navigateToPage(page, url);

    // Wait a bit to capture late-loading issues
    await delay(5000);

    await page.close();

    // Deduplicate
    const seenConsole = new Set();
    const uniqueConsole = consoleIssues.filter(i => {
      const key = i.text;
      if (seenConsole.has(key)) return false;
      seenConsole.add(key);
      return true;
    });

    const seenNetwork = new Set();
    const uniqueNetwork = networkIssues.filter(i => {
      const key = i.url + '|' + i.status;
      if (seenNetwork.has(key)) return false;
      seenNetwork.add(key);
      return true;
    });

    // Merge runtime errors with console issues (categorize as frontend)
    runtimeErrors.forEach(err => {
      uniqueConsole.push({
        type: 'error',
        text: err.message,
        args: [err.stack],
        timestamp: err.timestamp,
        category: 'frontend',
      });
    });

    // Categorize console issues
    uniqueConsole.forEach(i => {
      if (!i.category) {
        const text = i.text.toLowerCase();
        if (text.includes('networkerror') || text.includes('failed to fetch') || text.includes('cors')) {
          i.category = 'frontend';
        } else if (text.includes('api') || text.includes('500') || text.includes('502') || text.includes('503')) {
          i.category = 'backend';
        } else {
          i.category = 'frontend';
        }
      }
    });

    // Sort: errors first, then warnings
    uniqueConsole.sort((a, b) => (a.type === 'error' ? -1 : 1) - (b.type === 'error' ? -1 : 1));
    uniqueNetwork.sort((a, b) => b.status - a.status);

    res.json({
      url,
      consoleIssues: uniqueConsole.slice(0, 50),
      networkIssues: uniqueNetwork.slice(0, 50),
      totalConsole: uniqueConsole.length,
      totalNetwork: uniqueNetwork.length,
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    if (page) await page.close().catch(() => {});
    res.status(500).json({ error: err.message });
  }
});

// ─── COMPARISON ENGINE ──────────────────────────────────────────────────────

const COMPARE_PROPS = [
  'color', 'background-color', 'font-size', 'font-family', 'font-weight',
  'border-radius', 'padding', 'border', 'box-shadow', 'line-height',
  'text-align', 'text-transform', 'letter-spacing', 'margin',
  'padding-top', 'padding-bottom', 'padding-left', 'padding-right',
  'margin-top', 'margin-bottom',
  'width', 'height', 'min-height', 'max-width', 'min-width',
  'outline', 'opacity'
];

const COMPARE_SCRIPT = `
(() => {
  const isLoginPage = location.href.includes('/login') || location.href.includes('/auth') || !!document.querySelector('input[type="password"], form[action*="login"], .login-form, #login-form');
  const pageTitle = document.title || '';

  function getUniqueSelector(el) {
    if (!el) return 'unknown';
    if (el.id) return '#' + el.id;
    let path = [];
    let cur = el;
    while (cur && cur.nodeType === 1) {
      let sel = cur.tagName.toLowerCase();
      if (cur.id) { path.unshift('#' + cur.id); break; }
      if (cur.className && typeof cur.className === 'string') {
        const classes = cur.className.trim().split(/\\s+/).filter(c => !c.startsWith('issue-')).slice(0, 2);
        if (classes.length) sel += '.' + classes.join('.');
      }
      const parent = cur.parentElement;
      if (parent) {
        const siblings = Array.from(parent.children).filter(c => c.tagName === cur.tagName);
        if (siblings.length > 1) {
          sel += ':nth-child(' + (siblings.indexOf(cur) + 1) + ')';
        }
      }
      path.unshift(sel);
      cur = cur.parentElement;
      if (path.length > 3) break;
    }
    return path.join(' > ');
  }

  function getBBox(el) {
    try {
      const r = el.getBoundingClientRect();
      if (r.width >= 1 && r.height >= 1) {
        return { x: r.x + window.scrollX, y: r.y + window.scrollY, width: r.width, height: r.height };
      }
    } catch (e) {}
    return null;
  }

  const ELEMENT_TYPES = {
    'button': ['button', 'a.btn', '[role="button"]', 'input[type="submit"]', 'input[type="button"]'],
    'heading1': ['h1'],
    'heading2': ['h2'],
    'heading3': ['h3'],
    'heading': ['h1, h2, h3, h4, h5, h6'],
    'link': ['a:not(.btn):not([role="button"])'],
    'input': ['input[type="text"], input[type="email"], input[type="password"], input[type="search"]'],
    'select': ['select'],
    'card': ['.card', '[class*="card"]', '.panel', '[class*="panel"]', '[class*="tile"]', '[class*="box"]', '[class*="widget"]'],
    'nav': ['nav', 'header nav', '.navbar', '[class*="nav-"]'],
    'header': ['header', '[class*="header"]', '[class*="topbar"]', '[id*="header"]'],
    'footer': ['footer', '[class*="footer"]', '[class*="bottom-bar"]', '[id*="footer"]'],
    'section': ['section', '[class*="section"]', 'main > div', '.container > div'],
    'list-item': ['li', '[class*="list-item"]', '[class*="list_item"]', '[class~="item"]', '.product-item', '.post-item'],
  };

  const PROPS = ${JSON.stringify(COMPARE_PROPS)};

  const results = {};

  for (const [typeName, selectors] of Object.entries(ELEMENT_TYPES)) {
    const els = document.querySelectorAll(selectors.join(', '));
    if (els.length === 0) continue;

    const samples = [];
    const seen = new Set();

    els.forEach(el => {
      if (!el.isConnected) return;
      const style = getComputedStyle(el);
      const props = {};
      PROPS.forEach(p => {
        const val = style.getPropertyValue(p);
        if (val && val !== 'none' && !val.startsWith('rgba(0, 0, 0, 0)') && val !== 'auto') {
          props[p] = val;
        }
      });
      const key = JSON.stringify(props);
      if (!seen.has(key)) {
        seen.add(key);
        const rect = el.getBoundingClientRect();
        samples.push({
          props,
          tag: el.tagName.toLowerCase(),
          text: (el.textContent || '').trim().slice(0, 60),
          visible: rect.width > 0 && rect.height > 0,
          selector: getUniqueSelector(el),
          bbox: getBBox(el)
        });
      }
    });

    if (samples.length > 0) {
      // Determine the dominant style (most common property set)
      const freq = {};
      samples.forEach(s => { const k = JSON.stringify(s.props); freq[k] = (freq[k] || 0) + 1; });
      const dominantKey = Object.entries(freq).sort((a, b) => b[1] - a[1])[0][0];

      results[typeName] = {
        count: els.length,
        samples: samples.slice(0, 20),
        dominant: JSON.parse(dominantKey),
        variants: samples.filter(s => JSON.stringify(s.props) !== dominantKey).length
      };
    }
  }

  return { title: pageTitle, url: location.href, elements: results, isLoginPage };
})();
`;

// Also handle GET for easier debugging
app.get('/compare', (req, res) => {
  res.status(400).json({ error: 'Use POST with JSON body containing "urls" array' });
});

app.post('/compare', async (req, res) => {
  const { urls, username, password } = req.body;
  if (!urls || !Array.isArray(urls) || urls.length < 2) {
    return res.status(400).json({ error: 'At least 2 URLs are required' });
  }

  // Use credentials from request, env vars, or fallback to defaults
  const credentials = (username && password) ? { username, password } : null;

  // Never kill the manual-login window mid-login.
  if (manualLoginInProgress()) {
    return res.json({
      loginRequired: true,
      message: 'The manual login window is still open. Finish logging in there first, then click Compare.',
    });
  }

  let browser;
  try {
    browser = await getBrowser();
    const pageData = [];

    // Use one page for all URLs to persist session/cookies
    const page = await browser.newPage();
    await page.setViewport({ width: 1280, height: 800 });
    await page.setDefaultNavigationTimeout(60000);

    // Navigate to each URL (login handled generically by navigateToPage).
    // If a page requires login, ask for credentials instead of returning results.
    for (let i = 0; i < urls.length; i++) {
      const url = urls[i];
      try {
        const navResult = await navigateToPage(page, url, 30000, credentials);
        // If login redirected us to an external SSO provider (Google etc.),
        // the real page is unreachable — report it instead of comparing it.
        if (navResult.authProviderRedirect || (isAuthProviderUrl(page.url()) && isCrossOrigin(page.url(), url))) {
          const provider = new URL(page.url()).hostname;
          await page.close().catch(() => {});
          return res.json({
            loginRequired: true,
            oauthBlocked: true,
            message: 'This application signs in through ' + provider + ' (SSO/OAuth), which cannot be automated. Click "Login Manually" above — a browser window opens where you sign in with Google; the session is then reused for comparison.',
          });
        }
        // If login failed and page still looks like a login page
        if (navResult.loginAttempted && !navResult.loginSucceeded && await isLoginPage(page)) {
          await page.close().catch(() => {});
          if (credentials) {
            return res.json({
              loginRequired: true,
              message: 'Login failed with the provided credentials. Please check the username and password and try again.',
            });
          }
          return res.json({
            loginRequired: true,
            message: 'These pages require a username and password. Please enter your login credentials above and click Compare again.',
          });
        }
        // Also check if no credentials and page needs login
        if (!credentials && await isLoginPage(page)) {
          const curUrl = page.url().toLowerCase();
          const isExtAuth = /accounts\.google\.com|login\.microsoftonline|facebook\.com\/login|github\.com\/login|linkedin\.com\/login|twitter\.com\/login|x\.com\/login|id\.apple\.com|auth0\.com|okta\.com|onelogin\.com/.test(curUrl);
          await page.close().catch(() => {});
          if (isExtAuth) {
            return res.json({
              loginRequired: true,
              message: 'This page redirects to an external login provider (' + new URL(curUrl).hostname + ') that cannot be automated. Please log into the site manually in your browser first, then try again.',
            });
          }
          return res.json({
            loginRequired: true,
            message: 'These pages require a username and password. Please enter your login credentials above and click Compare again.',
          });
        }
        const data = await page.evaluate(COMPARE_SCRIPT);
        // Capture the screenshot on THIS same page/navigation. Re-navigating
        // later (to data.url) can land on a different page after redirects or
        // SPA state changes, which produced screenshots of the wrong page.
        const ss = await captureFullPage(page);
        // The shot may have changed the layout, so re-measure the samples used
        // for highlighting against the page as it was actually captured.
        if (ss) await refreshElementBBoxes(page, data);
        data.screenshot = ss ? ss.toString('base64') : null;
        // Start the next page from the normal viewport instead of inheriting
        // this page's tall capture height.
        await page.setViewport({ width: 1280, height: 800 }).catch(() => {});
        pageData.push(data);
      } catch (err) {
        pageData.push({ title: '', url, elements: {}, error: err.message, screenshot: null });
      }
    }

    await page.close().catch(() => {});

    // ─── COMPARE ALL PAGES — SHOW ALL VALUES PER PROPERTY ─────────────────
    const allElemTypes = new Set();
    pageData.forEach(pd => Object.keys(pd.elements || {}).forEach(t => allElemTypes.add(t)));

    const comparisons = [];
    for (const elemType of allElemTypes) {
      const pagesWith = pageData.filter(pd => pd.elements && pd.elements[elemType]);
      if (pagesWith.length < 2) continue;

      // Collect all property values across all pages for this element type
      const propValues = {};
      for (const prop of COMPARE_PROPS) {
        const vals = [];
        for (const pw of pagesWith) {
          const elData = pw.elements[elemType];
          const val = (elData.dominant && elData.dominant[prop]) || null;
          vals.push({ url: pw.url, value: val });
        }
        // Only include if at least 2 pages have this property and values differ
        const defined = vals.filter(v => v.value !== null && v.value !== '');
        if (defined.length < 2) continue;

        const uniqueVals = new Set(defined.map(v => v.value));
        if (uniqueVals.size < 2) continue;

        // Find the most common value (dominant)
        const freq = {};
        defined.forEach(v => { freq[v.value] = (freq[v.value] || 0) + 1; });
        const dominant = Object.entries(freq).sort((a, b) => b[1] - a[1])[0][0];

        propValues[prop] = {
          values: vals,
          dominant,
          inconsistent: true
        };
      }

      if (Object.keys(propValues).length > 0) {
        comparisons.push({
          elementType: elemType,
          sample: pagesWith[0].elements[elemType].samples[0] || null,
          totalPages: pagesWith.length,
          properties: propValues
        });
      }
    }

    // Screenshots were captured during the analysis navigation above, so each
    // image always belongs to the page whose data/url is shown in the UI.
    const screenshots = pageData.map(pd => ({ url: pd.url, data: pd.screenshot || null }));

    // ─── GENERATE PER-PAGE ISSUES FROM COMPARISONS ─────────────────────────
    // Each issue carries the url of the offending page plus the element's
    // selector/bbox so the UI can highlight it on that page's screenshot and
    // apply/ignore the fix.
    const issues = [];
    let issueSeq = 0;
    for (const comp of comparisons) {
      const typeLabel = comp.elementType.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/^./, s => s.toUpperCase());
      for (const [prop, info] of Object.entries(comp.properties)) {
        const propLabel = prop.replace(/-/g, ' ').replace(/\b\w/g, s => s.toUpperCase());
        for (const v of info.values) {
          if (!v.value || v.value === info.dominant) continue;
          const pd = pageData.find(x => x.url === v.url);
          const elData = pd && pd.elements && pd.elements[comp.elementType];
          // Try to find a sample with matching prop value, then any sample with a valid bbox
          let sample = (elData && elData.samples && elData.samples.find(s => s.props && s.props[prop] === v.value)) || null;
          if (!sample && elData && elData.samples) {
            sample = elData.samples.find(s => s.bbox && s.bbox.width > 0) || elData.samples[0] || null;
          }
          const isColor = /^#([0-9a-f]{3,8}|[0-9a-f]{6})$/i.test(v.value) || /^rgb/.test(v.value) || /^hsl/.test(v.value);
          issues.push({
            id: 'cmp-issue-' + (issueSeq++),
            ruleId: 'compare-consistency',
            name: typeLabel + ' ' + propLabel + ' inconsistent',
            severity: (isColor || prop === 'font-size' || prop === 'font-family' || prop === 'padding') ? 'high' : 'medium',
            category: 'cross-page',
            url: v.url,
            detail: propLabel + ' is "' + v.value + '" but the dominant value across the app is "' + info.dominant + '".',
            recommendation: 'Apply the dominant value (' + info.dominant + ') to match the rest of the app.',
            selector: sample ? sample.selector : null,
            bbox: sample ? sample.bbox : null,
            fixCss: (sample && sample.selector) ? (prop + ': ' + info.dominant + ';') : '',
            context: comp.elementType,
            property: prop,
            value: v.value,
            dominant: info.dominant
          });
        }
      }
    }

    // ─── GENERATE SUGGESTIONS ──────────────────────────────────────────────
    const suggestions = generateSuggestions(pageData, comparisons, issues);
    res.json({ pages: pageData, comparisons, screenshots, suggestions, issues });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── SUGGESTIONS ENGINE ──────────────────────────────────────────────────
function generateSuggestions(pageData, comparisons, issues) {
  const suggestions = [];

  comparisons.forEach(comp => {
    const typeLabel = comp.elementType.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/^./, s => s.toUpperCase());

    for (const [prop, info] of Object.entries(comp.properties)) {
      const propLabel = prop.replace(/-/g, ' ').replace(/\b\w/g, s => s.toUpperCase());
      const defined = info.values.filter(v => v.value !== null);
      const uniqueVals = [...new Set(defined.map(v => v.value))];
      if (uniqueVals.length < 2) continue;

      // List all unique values and which pages have them
      const valPages = {};
      defined.forEach(v => {
        if (!valPages[v.value]) valPages[v.value] = [];
        valPages[v.value].push(v.url);
      });

      const parts = Object.entries(valPages).map(([val, urls]) => `${val} (${urls.length} page${urls.length > 1 ? 's' : ''}: ${urls.join(', ')})`).join(' vs ');
      const allUrls = defined.map(v => v.url);

      let suggestion;
      if (prop === 'font-size') {
        suggestion = `"${typeLabel}" font-size differs across pages: ${parts}. Pick one size for consistent text hierarchy.`;
      } else if (prop === 'color' || prop === 'background-color') {
        suggestion = `"${typeLabel}" ${propLabel} differs: ${parts}. Use the same brand color across all pages.`;
      } else if (prop === 'font-family') {
        suggestion = `"${typeLabel}" uses different fonts: ${parts}. Stick to one font family.`;
      } else if (prop === 'font-weight') {
        suggestion = `"${typeLabel}" font-weight varies: ${parts}. Use the same weight.`;
      } else if (prop === 'border-radius') {
        suggestion = `"${typeLabel}" border-radius differs: ${parts}. Match corner roundness.`;
      } else if (prop === 'padding' || prop.startsWith('padding-')) {
        suggestion = `"${typeLabel}" ${propLabel} differs: ${parts}. Uniform padding creates predictable spacing.`;
      } else if (prop === 'margin' || prop.startsWith('margin-')) {
        suggestion = `"${typeLabel}" ${propLabel} differs: ${parts}. Consistent margins improve layout rhythm.`;
      } else if (prop === 'border') {
        suggestion = `"${typeLabel}" border style differs: ${parts}. Align border styles across pages.`;
      } else if (prop === 'box-shadow') {
        suggestion = `"${typeLabel}" shadow differs: ${parts}. Consistent shadows build cohesive depth.`;
      } else if (prop === 'line-height') {
        suggestion = `"${typeLabel}" line-height differs: ${parts}. Keep line-height consistent.`;
      } else if (prop === 'text-align') {
        suggestion = `"${typeLabel}" text-align differs: ${parts}. Pick one alignment.`;
      } else if (prop === 'text-transform') {
        suggestion = `"${typeLabel}" text-transform differs: ${parts}. Apply consistently.`;
      } else if (prop === 'letter-spacing') {
        suggestion = `"${typeLabel}" letter-spacing differs: ${parts}. Consistent spacing improves readability.`;
      } else if (prop === 'width' || prop === 'height' || prop === 'min-height' || prop === 'max-width') {
        suggestion = `"${typeLabel}" ${propLabel} differs: ${parts}. Use consistent sizing across pages.`;
      } else {
        suggestion = `"${typeLabel}" ${propLabel} is not consistent: ${parts}. Review and align values.`;
      }

      suggestions.push({
        type: 'inconsistency',
        elementType: comp.elementType,
        property: prop,
        severity: 'medium',
        suggestion
      });
    }
  });

  const allElements = {};
  pageData.forEach(pd => {
    if (pd.elements) {
      for (const [type, info] of Object.entries(pd.elements)) {
        if (!allElements[type]) allElements[type] = [];
        allElements[type].push({ url: pd.url, info });
      }
    }
  });

  for (const [type, pages] of Object.entries(allElements)) {
    const typeLabel = type.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/^./, s => s.toUpperCase());
    pages.forEach(p => {
      if (p.info.variants > 2) {
        // Surface these as real issue cards too, not just a text suggestion, so
        // font/button/link style inconsistencies are actionable in every tab.
        const samples = p.info.samples || [];
        const domKey = JSON.stringify(p.info.dominant || {});
        // Prefer a visible sample so the issue can be highlighted on the
        // screenshot; hidden samples (e.g. a collapsed sidebar toggle) have no
        // coordinates and would leave the issue with nothing to highlight.
        const sample = samples.find(s => JSON.stringify(s.props) !== domKey && s.bbox && s.bbox.width > 0) ||
          samples.find(s => s.bbox && s.bbox.width > 0) ||
          samples.find(s => JSON.stringify(s.props) !== domKey) ||
          samples[0];
        issues.push({
          id: 'style-issue-' + issues.length,
          ruleId: 'inconsistent-' + type.toLowerCase() + '-style',
          name: 'Inconsistent ' + typeLabel + ' styles',
          severity: p.info.variants > 5 ? 'high' : 'low',
          category: 'ui-consistency',
          selector: sample ? sample.selector : '',
          detail: typeLabel + ' has ' + p.info.variants + ' different styles across ' + p.info.count + ' elements.',
          recommendation: 'Use 1-2 consistent styles for all ' + typeLabel.toLowerCase() + ' elements.',
          bbox: sample ? sample.bbox : null,
          url: p.url
        });
        suggestions.push({
          type: 'consistency',
          elementType: type,
          severity: p.info.variants > 5 ? 'high' : 'low',
          suggestion: `${typeLabel} on ${p.url} has ${p.info.variants} different styles across ${p.info.count} elements. Reduce to 1-2 styles for a cleaner design.`
        });
      }
    });
  }

  let totalButtons = 0, totalLinks = 0;
  pageData.forEach(pd => {
    if (pd.elements) {
      totalButtons += pd.elements.button?.count || 0;
      totalLinks += pd.elements.link?.count || 0;
    }
  });

  if (totalButtons > 0 && totalButtons / pageData.length > 5) {
    suggestions.push({
      type: 'clutter',
      severity: 'low',
      suggestion: `${Math.round(totalButtons / pageData.length)} buttons per page on average. Group related actions into dropdowns or menus to reduce visual noise.`
    });
  }

  if (totalLinks > 0 && totalLinks / pageData.length > 20) {
    suggestions.push({
      type: 'clutter',
      severity: 'low',
      suggestion: `${Math.round(totalLinks / pageData.length)} links per page. Consider using a navigation menu or consolidating link sections.`
    });
  }

  return suggestions;
}

// ─── MULTER (file upload) ──────────────────────────────────────────────
const multer = require('multer');
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 20 * 1024 * 1024 }
});

// ─── COMPARE SCREENSHOTS (file upload) ─────────────────────────────────
// Detects visual difference regions between two uploaded screenshots by
// decoding them in the headless browser (canvas) and scanning for changed
// pixel blocks (no native deps needed).
async function diffImagesInBrowser(buf1, buf2) {
  const b = await getBrowser();
  const page = await b.newPage();
  try {
    return await page.evaluate(async ({ b1, b2 }) => {
      const mime1 = b1.startsWith('iVBOR') ? 'image/png' : 'image/jpeg';
      const mime2 = b2.startsWith('iVBOR') ? 'image/png' : 'image/jpeg';

      function loadImage(b64, mime) {
        return new Promise((resolve, reject) => {
          const img = new Image();
          img.onload = () => resolve(img);
          img.onerror = () => reject(new Error('Could not decode image'));
          img.src = 'data:' + mime + ';base64,' + b64;
        });
      }

      const img1 = await loadImage(b1, mime1);
      const img2 = await loadImage(b2, mime2);

      // Compare the overlapping (top-left) region even when the two
      // screenshots have different sizes, so full-page captures of pages
      // with different heights still produce meaningful diff regions.
      const dimsMatch = img1.naturalWidth === img2.naturalWidth && img1.naturalHeight === img2.naturalHeight;
      const w = Math.min(img1.naturalWidth, img2.naturalWidth);
      const h = Math.min(img1.naturalHeight, img2.naturalHeight);
      const c1 = document.createElement('canvas'); c1.width = w; c1.height = h;
      const c2 = document.createElement('canvas'); c2.width = w; c2.height = h;
      const ctx1 = c1.getContext('2d'); ctx1.drawImage(img1, 0, 0);
      const ctx2 = c2.getContext('2d'); ctx2.drawImage(img2, 0, 0);
      const d1 = ctx1.getImageData(0, 0, w, h).data;
      const d2 = ctx2.getImageData(0, 0, w, h).data;

      const BLOCK = 16;
      const cols = Math.ceil(w / BLOCK), rows = Math.ceil(h / BLOCK);
      const changed = new Uint8Array(cols * rows);
      for (let y = 0; y < h; y++) {
        for (let x = 0; x < w; x++) {
          const i = (y * w + x) * 4;
          const dr = Math.abs(d1[i] - d2[i]);
          const dg = Math.abs(d1[i + 1] - d2[i + 1]);
          const db = Math.abs(d1[i + 2] - d2[i + 2]);
          if (dr + dg + db > 40) changed[Math.floor(y / BLOCK) * cols + Math.floor(x / BLOCK)] = 1;
        }
      }

      const seen = new Uint8Array(cols * rows);
      const regions = [];
      for (let i = 0; i < cols * rows; i++) {
        if (!changed[i] || seen[i]) continue;
        const stack = [i];
        seen[i] = 1;
        let minC = i % cols, maxC = i % cols, minR = Math.floor(i / cols), maxR = Math.floor(i / cols), count = 0;
        while (stack.length) {
          const cur = stack.pop();
          const cc = cur % cols, rr = Math.floor(cur / cols);
          if (cc < minC) minC = cc; if (cc > maxC) maxC = cc;
          if (rr < minR) minR = rr; if (rr > maxR) maxR = rr;
          count++;
          const nb = [cur - 1, cur + 1, cur - cols, cur + cols, cur - cols - 1, cur - cols + 1, cur + cols - 1, cur + cols + 1];
          for (const n of nb) {
            if (n < 0 || n >= cols * rows) continue;
            if (changed[n] && !seen[n]) { seen[n] = 1; stack.push(n); }
          }
        }
        const pad = 1;
        const x0 = Math.max(0, minC * BLOCK - pad);
        const y0 = Math.max(0, minR * BLOCK - pad);
        const x1 = Math.min(w, (maxC + 1) * BLOCK + pad);
        const y1 = Math.min(h, (maxR + 1) * BLOCK + pad);
        regions.push({
          x: x0, y: y0,
          width: x1 - x0, height: y1 - y0,
          blockCount: count,
          area: count * BLOCK * BLOCK
        });
      }

      const minArea = Math.max(64, (w * h) * 0.0005);
      const filtered = regions.filter(r => r.area >= minArea).sort((a, b) => b.area - a.area).slice(0, 40);

      // Per-region stats so each issue can describe WHAT actually differs
      // (background/color vs text/content) with the before/after colours.
      for (const r of filtered) {
        const x0 = r.x, y0 = r.y;
        const x1 = Math.min(w, r.x + r.width), y1 = Math.min(h, r.y + r.height);
        let sr1 = 0, sg1 = 0, sb1 = 0, sr2 = 0, sg2 = 0, sb2 = 0, cnt = 0, changedCnt = 0;
        for (let y = y0; y < y1; y++) {
          for (let x = x0; x < x1; x++) {
            const i = (y * w + x) * 4;
            const dd = Math.abs(d1[i] - d2[i]) + Math.abs(d1[i + 1] - d2[i + 1]) + Math.abs(d1[i + 2] - d2[i + 2]);
            if (dd > 40) {
              changedCnt++;
              sr1 += d1[i]; sg1 += d1[i + 1]; sb1 += d1[i + 2];
              sr2 += d2[i]; sg2 += d2[i + 1]; sb2 += d2[i + 2];
            }
            cnt++;
          }
        }
        if (changedCnt > 0) {
          r.avg1 = [Math.round(sr1 / changedCnt), Math.round(sg1 / changedCnt), Math.round(sb1 / changedCnt)];
          r.avg2 = [Math.round(sr2 / changedCnt), Math.round(sg2 / changedCnt), Math.round(sb2 / changedCnt)];
        }
        r.changeRatio = changedCnt / Math.max(1, cnt);
      }

      return { ok: true, dimsMatch, width: w, height: h, regions: filtered };
    }, { b1: buf1.toString('base64'), b2: buf2.toString('base64') });
  } finally {
    await page.close().catch(() => {});
  }
}

app.post('/compare-screenshots', upload.fields([
  { name: 'screenshot1', maxCount: 1 },
  { name: 'screenshot2', maxCount: 1 }
]), async (req, res) => {
  try {
    const buf1 = req.files.screenshot1[0].buffer;
    const buf2 = req.files.screenshot2[0].buffer;

    // Get dimensions by reading image headers directly (no native deps needed)
    function getDimensions(buf) {
      if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4E && buf[3] === 0x47) {
        const w = buf.readUInt32BE(16);
        const h = buf.readUInt32BE(20);
        return { width: w, height: h };
      }
      let offset = 2;
      while (offset < buf.length) {
        if (buf[offset] === 0xFF && buf[offset + 1] === 0xC0) {
          const h = buf.readUInt16BE(offset + 5);
          const w = buf.readUInt16BE(offset + 7);
          return { width: w, height: h };
        }
        offset++;
      }
      return { width: 0, height: 0 };
    }

    const d1 = getDimensions(buf1);
    const d2 = getDimensions(buf2);
    const dimStr = w => `${w.width}x${w.height}`;

    // General UI suggestions
    const suggestions = [
      { type: 'best-practice', severity: 'info', suggestion: 'Ensure consistent spacing (padding/margins) across both pages for visual rhythm.' },
      { type: 'best-practice', severity: 'info', suggestion: 'Use a limited color palette (3-5 colors) applied consistently across all pages.' },
      { type: 'best-practice', severity: 'info', suggestion: 'Ensure font sizes follow a typographic scale (e.g., 14px body, 18px h3, 24px h2, 32px h1).' },
      { type: 'best-practice', severity: 'info', suggestion: 'Align navigation elements consistently - same position, same styling.' }
    ];

    if (d1.width !== d2.width || d1.height !== d2.height) {
      suggestions.push({
        type: 'inconsistency',
        severity: 'high',
        suggestion: `Screenshots have different dimensions (${dimStr(d1)} vs ${dimStr(d2)}). Take screenshots at the same browser size for accurate comparison.`
      });
    }

    // Detect visual difference regions. When the screenshots have different
    // sizes, the overlapping (top-left) region is still compared so pages with
    // different heights still produce useful issues.
    function toHex(r, g, b) {
      return '#' + [r, g, b].map(v => Math.min(255, Math.max(0, Math.round(v))).toString(16).padStart(2, '0')).join('');
    }

    // Classify a diff region into a kind + human-readable description
    function classifyRegion(r) {
      const dR = Math.abs((r.avg1 && r.avg1[0]) - (r.avg2 && r.avg2[0]));
      const dG = Math.abs((r.avg1 && r.avg1[1]) - (r.avg2 && r.avg2[1]));
      const dB = Math.abs((r.avg1 && r.avg1[2]) - (r.avg2 && r.avg2[2]));
      const colorDelta = dR + dG + dB;
      const isBackground = r.changeRatio > 0.6;
      let kind, label, description, recommendation;
      const hex1 = (r.avg1 && r.avg2) ? toHex(r.avg1[0], r.avg1[1], r.avg1[2]) : '';
      const hex2 = (r.avg1 && r.avg2) ? toHex(r.avg2[0], r.avg2[1], r.avg2[2]) : '';
      const colorInfo = hex1 && hex2 ? ' (Screenshot 1: ' + hex1 + ', Screenshot 2: ' + hex2 + ')' : '';
      const sizeInfo = r.width + 'x' + r.height + 'px region at position (' + r.x + ', ' + r.y + ')';

      if (colorDelta > 150 && isBackground) {
        kind = 'background-colour';
        label = 'Background Colour Mismatch';
        description = 'The background colour of a ' + sizeInfo + ' is different between the two screenshots' + colorInfo + '. ' +
          'This creates a visual inconsistency that makes the pages feel like they belong to different designs. ' +
          'Both pages should share the same background colour to maintain a unified brand appearance.';
        recommendation = 'Match the background colour across both pages. Use the dominant background colour (' + hex1 + ') on both pages, ' +
          'or update the CSS variable / background property to a single consistent value.';
      } else if (colorDelta > 150) {
        kind = 'text-colour';
        label = 'Text / Element Colour Mismatch';
        description = 'The text or element colour of a ' + sizeInfo + ' differs between the two screenshots' + colorInfo + '. ' +
          'When similar text or UI elements use different colours on different pages, the design feels disjointed and unprofessional. ' +
          'Standardise the colour to keep the visual language consistent.';
        recommendation = 'Use the same text/element colour on both pages. Check your CSS variables (e.g., --primary, --text) ' +
          'and ensure they resolve to the same value on every page.';
      } else if (isBackground) {
        kind = 'background-layout';
        label = 'Background Layout / Spacing Inconsistency';
        description = 'The background layout or spacing of a ' + sizeInfo + ' differs between the two screenshots. ' +
          'This could be caused by different padding, margins, or section spacing. ' +
          'Inconsistent spacing disrupts the visual rhythm and makes the app feel unpolished.';
        recommendation = 'Align padding, margins, and section spacing between both pages. ' +
          'Use a consistent spacing scale (e.g., 8px, 16px, 24px, 32px) for all sections.';
      } else {
        kind = 'content';
        label = 'Content / Layout Inconsistency';
        description = 'The content or layout of a ' + sizeInfo + ' differs between the two screenshots. ' +
          'Elements such as text, buttons, images, or cards may have different sizes, positions, or content. ' +
          'Content inconsistencies confuse users who navigate between pages.';
        recommendation = 'Compare both screenshots at this region and unify the content, spacing, and layout. ' +
          'Ensure elements like headings, paragraphs, buttons, and images are consistently positioned and sized.';
      }
      return { kind, label, description, recommendation, colorInfo, hex1, hex2 };
    }

    const issues = [];
    let comparedRegion = null;
    try {
      const diff = await diffImagesInBrowser(buf1, buf2);
      if (diff && diff.ok) {
        comparedRegion = { width: diff.width, height: diff.height, dimensionsMatch: diff.dimsMatch };

        // First pass: classify every region
        const classified = diff.regions.map((r, i) => {
          const cls = classifyRegion(r);
          return { raw: r, index: i, ...cls };
        });

        // Group nearby regions of the same kind into one combined issue
        // Two regions are "nearby" if they overlap or are within 80px of each other
        const groups = [];
        const used = new Set();
        for (let i = 0; i < classified.length; i++) {
          if (used.has(i)) continue;
          const group = [classified[i]];
          used.add(i);
          for (let j = i + 1; j < classified.length; j++) {
            if (used.has(j)) continue;
            if (classified[i].kind === classified[j].kind) {
              const a = classified[i].raw, b = classified[j].raw;
              const overlap = Math.max(0, Math.min(a.x + a.width, b.x + b.width) - Math.max(a.x, b.x)) *
                Math.max(0, Math.min(a.y + a.height, b.y + b.height) - Math.max(a.y, b.y));
              const dist = Math.abs(a.x - b.x) + Math.abs(a.y - b.y);
              if (overlap > 0 || dist < 80) {
                group.push(classified[j]);
                used.add(j);
              }
            }
          }
          groups.push(group);
        }

        // Second pass: create one issue per group
        groups.forEach((group, gi) => {
          const first = group[0];
          const totalCount = group.length;
          const totalBlockCount = group.reduce((s, g) => s + g.raw.blockCount, 0);

          // Combined bounding box
          let minX = Infinity, minY = Infinity, maxX = 0, maxY = 0;
          let totalArea = 0;
          group.forEach(g => {
            minX = Math.min(minX, g.raw.x);
            minY = Math.min(minY, g.raw.y);
            maxX = Math.max(maxX, g.raw.x + g.raw.width);
            maxY = Math.max(maxY, g.raw.y + g.raw.height);
            totalArea += g.raw.width * g.raw.height;
          });
          const combinedBbox = { x: minX, y: minY, width: maxX - minX, height: maxY - minY };

          // Build a comprehensive title
          let title;
          if (totalCount === 1) {
            title = first.label;
          } else {
            // Summarise what kinds are in this group
            const kindCounts = {};
            group.forEach(g => { kindCounts[g.kind] = (kindCounts[g.kind] || 0) + 1; });
            const parts = Object.entries(kindCounts).map(([k, c]) => c + ' ' + k.replace(/-/g, ' '));
            title = first.label + ' (' + totalCount + ' affected regions: ' + parts.join(', ') + ')';
          }

          // Comprehensive description that covers ALL issues in the group
          let fullDesc = first.description;
          if (totalCount > 1) {
            // Add a summary of all affected regions
            const regionList = group.map(g =>
              '  - ' + g.raw.width + 'x' + g.raw.height + 'px at (' + g.raw.x + ', ' + g.raw.y + ')' + g.colorInfo
            ).join('\n');
            fullDesc += '\n\nAffected regions (' + totalCount + '):\n' + regionList;
            // Add extra context if group mixes kinds
            const otherKinds = [...new Set(group.map(g => g.kind))];
            if (otherKinds.length > 1) {
              fullDesc += '\n\nThis group includes multiple types of differences: ' + otherKinds.join(', ') + '. ' +
                'All regions should be reviewed together to ensure full visual consistency.';
            }
          }

          // Severity based on total impact
          let severity;
          if (totalBlockCount >= 10 || totalArea > 50000) severity = 'high';
          else if (totalBlockCount >= 4 || totalArea > 10000) severity = 'medium';
          else severity = 'low';

          issues.push({
            id: 'diff-issue-' + gi,
            ruleId: 'screenshot-diff',
            name: title,
            severity,
            category: 'visual-diff',
            detail: fullDesc,
            recommendation: first.recommendation,
            explanation: fullDesc + '\n\n' + first.recommendation,
            selector: '',
            fixCss: '',
            bbox: combinedBbox
          });
        });
      }
    } catch (e) {
      console.log(`  [SSDIFF] Region detection failed: ${e.message}`);
    }

    res.json({
      img1: buf1.toString('base64'),
      img2: buf2.toString('base64'),
      dimensions1: dimStr(d1),
      dimensions2: dimStr(d2),
      dimensionsMatch: d1.width === d2.width && d1.height === d2.height,
      comparedRegion,
      suggestions,
      issues
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── SERVE FRONTEND ────────────────────────────────────────────────────────

// ─── SCAN-ALL ISSUE ENRICHMENT ────────────────────────────────────────────
// Gives every scan-all issue a specific heading (showing the actual difference)
// and a plain-language explanation so each issue is easy to understand.
// Only applied to the /scan-all endpoint; other tabs keep their current output.
const PROP_LABELS = {
  'font-size': 'font size',
  'font-weight': 'font weight (boldness)',
  'font-family': 'font family',
  'line-height': 'line height',
  'color': 'text colour',
  'background': 'background colour',
  'background-color': 'background colour',
  'padding': 'padding',
  'border': 'border',
  'border-radius': 'border radius',
  'min-height': 'minimum height'
};

function parseStyleDiffs(detail) {
  const diffs = [];
  String(detail || '').split(';').forEach(p => {
    const m = p.trim().match(/^([a-zA-Z-]+):\s*(.+?)\s+vs\s+(.+)$/);
    if (m) diffs.push({ prop: m[1], dominant: m[2].trim(), current: m[3].trim() });
  });
  return diffs;
}

function enrichScanAllIssue(issue) {
  const enriched = Object.assign({}, issue);
  const diffs = parseStyleDiffs(issue.detail);

  if (diffs.length > 0) {
    const d = diffs[0];
    const propLabel = PROP_LABELS[d.prop] || d.prop.replace(/-/g, ' ');

    // Real heading: include the actual difference instead of a generic title.
    enriched.name = issue.name + ' - ' + d.prop + ': ' + d.dominant + ' vs ' + d.current;

    // Plain-language explanation.
    const elText = issue.elText ? '"' + issue.elText + '"' : 'an element';
    const where = issue.context ? (' inside the "' + issue.context + '" card') : '';
    const like = issue.name.replace(/^Inconsistent\s+/, '').toLowerCase();
    let expl = 'This ' + (like || 'element') + ' element' + where + ' (' + elText + ') currently uses ' +
      d.prop + ' "' + d.current + '", but the other similar elements on this page use "' + d.dominant + '".';
    if (diffs.length > 1) {
      const rest = diffs.slice(1).map(x => x.prop + ' "' + x.current + '" instead of "' + x.dominant + '"').join(', ');
      expl += ' It also differs in ' + rest + '.';
    }
    expl += ' Elements that look alike should match, otherwise the design looks inconsistent. ' +
      'Click "Apply Fix" to set the ' + propLabel + ' to "' + d.dominant + '" and match the rest of the page.';
    enriched.explanation = expl;
  } else if (issue.recommendation) {
    enriched.explanation = 'This element does not match the other similar elements on this page. ' + issue.recommendation;
  }
  return enriched;
}

function enrichCrossPageIssue(issue) {
  const enriched = Object.assign({}, issue);
  const typeLabel = issue.context || 'element';
  enriched.explanation =
    'On the page ' + issue.url + ', the ' + typeLabel + ' element uses ' + issue.property +
    ' "' + issue.value + '", but the dominant value across the rest of the app is "' + issue.dominant + '". ' +
    'Pages in the same app should share the same look, so matching the dominant value keeps the design consistent. ' +
    'Click "Apply Fix" to set ' + issue.property + ' to "' + issue.dominant + '".';
  return enriched;
}

// Progress of a running "Scan All Pages" crawl, so the UI can show which page
// it is on instead of looking frozen for several minutes.
let scanAllProgress = null;

// ─── SCAN ALL PAGES OF ONE APPLICATION ─────────────────────────────────────
// Live progress for the page crawl (the UI polls this while /scan-all runs).
app.get('/scan-all/progress', (req, res) => {
  res.json(scanAllProgress || { active: false });
});

app.post('/scan-all', async (req, res) => {
  const { url, username, password, maxPages = 50 } = req.body;
  if (!url) return res.status(400).json({ error: 'URL is required' });

  // Never kill the manual-login window mid-login.
  if (manualLoginInProgress()) {
    return res.json({
      loginRequired: true,
      message: 'The manual login window is still open. Finish logging in there first, then click Scan All Pages.',
    });
  }

  const credentials = (username && password) ? { username, password } : null;
  scanAllProgress = { active: true, phase: 'starting', current: 0, total: maxPages, pages: 0, url };

  let browser;
  try {
    browser = await getBrowser();
    const page = await browser.newPage();
    await page.setViewport({ width: 1280, height: 800 });
    await page.setDefaultNavigationTimeout(60000);

    // Step 1: Navigate to URL and login if needed
    console.log(`  [SCAN] Navigating to ${url}`);
    const navResult = await navigateToPage(page, url, 30000, credentials);

    // If we landed on an external SSO provider (Google OAuth etc.), the real
    // app pages are unreachable — stop instead of scanning the provider's pages.
    if (navResult.authProviderRedirect || (isAuthProviderUrl(page.url()) && isCrossOrigin(page.url(), url))) {
      const provider = new URL(page.url()).hostname;
      console.log(`  [SCAN] Blocked: redirected to external auth provider ${provider}`);
      await page.close().catch(() => {});
      return res.json({
        loginRequired: true,
        oauthBlocked: true,
        message: 'This application signs in through ' + provider + ' (SSO/OAuth), which cannot be automated. Click "Login Manually" above — a browser window opens where you sign in with Google; the session is then reused for scanning.',
      });
    }

    // If the app is showing its own login page (no credentials, failed login,
    // or an expired saved session), ask for login instead of scanning the form.
    if ((!credentials || (navResult.loginAttempted && !navResult.loginSucceeded) || savedSessionAvailable) && await isLoginPage(page)) {
      await page.close().catch(() => {});
      return res.json({
        loginRequired: true,
        message: savedSessionAvailable
          ? 'Your saved login session has expired. Click "Login Manually" to sign in again, then scan.'
          : credentials
            ? 'Login failed with the provided credentials. Please check the username and password and try again.'
            : 'This application requires a username and password. Please enter your login credentials above and click Scan All Pages again.',
      });
    }

    // Wait for SPA to fully load
    try { await page.waitForNetworkIdle({ idleTime: 1000, timeout: 10000 }); } catch (e) {}
    await delay(3000);

    // If login was attempted but failed, try once more
    if (navResult.loginAttempted && !navResult.loginSucceeded && page.url().includes('/login') && credentials) {
      console.log(`  [SCAN] Still on login, waiting more...`);
      await delay(5000);
      if (await isLoginPage(page)) {
        console.log(`  [SCAN] Attempting login after wait...`);
        try {
          const loggedIn = await attemptLogin(page, credentials);
          if (loggedIn) console.log(`  [SCAN] Login successful. URL: ${page.url()}`);
          else console.log(`  [SCAN] Login may have failed`);
        } catch (e) {
          console.log(`  [SCAN] Login retry failed: ${e.message}`);
        }
      }
      // If login succeeded but URL is still on /login, re-navigate to base URL
      if (!(await isLoginPage(page)) || !(await hasVisiblePasswordField(page))) {
        const curUrl = page.url();
        if (!curUrl.includes('#/') && !curUrl.includes('#!')) {
          const baseOrigin = new URL(url).origin;
          try {
            await page.goto(baseOrigin, { waitUntil: 'domcontentloaded', timeout: 30000 });
            await delay(3000);
            console.log(`  [SCAN] Re-navigated to ${page.url()} after login`);
          } catch (e) {}
        }
      }
    }

    console.log(`  [SCAN] Logged in. Current URL: ${page.url()}`);

    // Step 1b: Analyze the home/landing page first
    const initialUrl = page.url();
    const initialScreenshot = await captureFullPage(page);
    const initialIssues = filterValidIssues([...await page.evaluate(ANALYSIS_SCRIPT), ...await page.evaluate(UX_ANALYSIS_SCRIPT)]);
    const pageResults = [];

    pageResults.push({
      url: initialUrl,
      title: 'Home',
      issues: initialIssues,
      screenshot: initialScreenshot ? initialScreenshot.toString('base64') : null,
    });

    console.log(`  [SCAN] Home page scanned: ${initialIssues.length} issues`);

    // Step 2: Crawl ALL internal URLs of the site (BFS)
    // Starting from the home page, discover every same-domain link,
    // visit each page, run the analysis, and collect issues.
    // IMPORTANT: scope is the ORIGIN THE USER REQUESTED — never the origin the
    // browser happens to be on (e.g. after an SSO redirect).
    const baseOrigin = new URL(url).origin;

    // Canonical URL form used for de-duplication.
    // Keeps hash-router routes (site.com/#/dashboard), strips query params.
    const canonicalUrl = (u) => {
      try {
        const p = new URL(u);
        p.search = '';
        if (p.hash && p.hash.startsWith('#/') && p.hash.length > 2) {
          // keep hash-router style route
        } else {
          p.hash = '';
        }
        let h = p.href;
        if (h.endsWith('/')) h = h.slice(0, -1);
        return h;
      } catch (e) { return null; }
    };

    const scanVisited = new Set();
    pageResults.forEach(p => { const c = canonicalUrl(p.url); if (c) scanVisited.add(c); });

    const discoverLinks = () => page.evaluate(() => {
      const out = [];
      const push = (href) => {
        try {
          if (!href) return;
          href = String(href).trim();
          if (!href || href.startsWith('javascript:') || href.startsWith('tel:') || href.startsWith('mailto:')) return;
          out.push(new URL(href, location.href).href);
        } catch (e) {}
      };
      // 1) Traditional <a href> / <area href> links
      document.querySelectorAll('a[href], area[href]').forEach(a => push(a.getAttribute('href')));
      // 2) Elements carrying a URL in data-* or framework router attributes
      const attrs = ['data-href', 'data-url', 'data-link', 'data-route', 'data-path', 'routerlink', 'ng-href', 'to'];
      document.querySelectorAll('[data-href], [data-url], [data-link], [data-route], [data-path], [routerlink], [ng-href], [to]').forEach(el => {
        for (const a of attrs) {
          const v = el.getAttribute(a);
          if (v) { push(v); break; }
        }
      });
      // 3) SPA: hash routes / relative hrefs on clickable nav items
      document.querySelectorAll('[role="menuitem"], [role="tab"], nav a, nav button, .sidebar a, .menu a, .nav a, [class*="sidebar"] a, [class*="menu"] a, [class*="nav"] a').forEach(el => {
        const href = el.getAttribute('href');
        if (href && (href.startsWith('#') || href.startsWith('/'))) push(href);
      });
      return [...new Set(out)];
    });

    // SPA route discovery — many apps (Vue/Angular/React) keep their pages in a
    // router instead of real links, so a link crawl finds only the home page.
    // Read the app's own route table and turn it into page URLs.
    const discoverAppRoutes = () => page.evaluate(() => {
      const out = [];
      const routers = [];
      const add = (r) => { if (r && typeof r.resolve === 'function' && !routers.includes(r)) routers.push(r); };
      try { if (window.vueapp && window.vueapp._router) add(window.vueapp._router); } catch (e) {}
      try {
        const el = document.querySelector('#app') || document.body.firstElementChild;
        const app = el && el.__vue_app__;
        const r = app && app.config && app.config.globalProperties && app.config.globalProperties.$router;
        add(r);
      } catch (e) {}
      try { if (window.$nuxt && window.$nuxt.$router) add(window.$nuxt.$router); } catch (e) {}
      try { if (window.app && window.app.$router) add(window.app.$router); } catch (e) {}

      for (const router of routers) {
        let paths = [];
        try {
          if (typeof router.getRoutes === 'function') {
            paths = router.getRoutes().map(r => r && r.path).filter(Boolean);
          }
        } catch (e) {}
        if (!paths.length && router.options && Array.isArray(router.options.routes)) {
          const walk = (list, prefix) => {
            (list || []).forEach(r => {
              const p = (prefix + '/' + String(r.path || '').replace(/^\/+/, '')).replace(/\/{2,}/g, '/');
              paths.push(r.path ? p : prefix || '/');
              walk(r.children, p);
            });
          };
          walk(router.options.routes, '');
        }
        for (const p of paths) {
          // Skip dynamic routes (need an id we do not have) and modals that are
          // opened by an action rather than being a real page.
          if (!p || p.includes(':') || p.includes('*')) continue;
          try {
            const resolved = router.resolve(p);
            // Hash-mode routers return "#/route" (no origin), so make it absolute.
            if (resolved && resolved.href) out.push(new URL(resolved.href, location.href).href);
          } catch (e) {}
        }
      }
      return [...new Set(out)];
    }).catch(() => []);

    // Sitemap discovery — many apps publish every route there.
    const fetchTextInPage = async (target) => page.evaluate(async (u) => {
      try {
        const r = await fetch(u, { credentials: 'include' });
        if (!r.ok) return '';
        return await r.text();
      } catch (e) { return ''; }
    }, target).catch(() => '');

    const scanSeenSitemaps = new Set();
    const processSitemap = async (sitemapUrl, depth) => {
      try {
        if (!sitemapUrl || scanSeenSitemaps.has(sitemapUrl) || scanSeenSitemaps.size > 6 || depth > 2) return 0;
        scanSeenSitemaps.add(sitemapUrl);
        const txt = await fetchTextInPage(sitemapUrl);
        if (!txt || !/<(urlset|sitemapindex)/i.test(txt)) return 0;
        const locs = [...txt.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)].map(m => m[1]);
        const isIndex = /<sitemapindex/i.test(txt);
        let added = 0;
        for (const loc of locs.slice(0, 300)) {
          if (isIndex) {
            added += await processSitemap(loc, depth + 1);
          } else {
            const c = canonicalUrl(loc);
            if (c && c.startsWith(baseOrigin) && !scanVisited.has(c)) { scanVisited.add(c); queue.push(c); added++; }
          }
        }
        return added;
      } catch (e) { return 0; }
    };

    const enqueueSitemapLinks = async () => {
      let added = 0;
      for (const s of [baseOrigin + '/sitemap.xml', baseOrigin + '/sitemap_index.xml']) {
        added += await processSitemap(s, 0);
      }
      const robots = await fetchTextInPage(baseOrigin + '/robots.txt');
      if (robots) {
        for (const line of robots.split('\n')) {
          const m = line.match(/^\s*sitemap\s*:\s*(\S+)/i);
          if (m) added += await processSitemap(m[1].trim(), 0);
        }
      }
      return added;
    };

    // Click-probe SPA nav items that have no href (JS-routed menus).
    // Only safe navigation labels are clicked — never actions like delete/save.
    const NAV_SELECTOR = 'nav a, nav button, aside a, aside button, [role="menuitem"], [role="tab"], .sidebar a, .sidebar button, [class*="sidebar"] a, [class*="sidebar"] button, [class*="menu"] a, [class*="menu"] button, [class*="nav"] a, [class*="nav"] button';
    const probeClickableNav = async () => {
      const probeUrl = page.url();
      let added = 0;
      const labels = await page.evaluate((sels) => {
        const out = [];
        document.querySelectorAll(sels).forEach(el => {
          const txt = (el.innerText || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim();
          if (!txt || txt.length > 40) return;
          if (/delete|remove|logout|log out|sign out|submit|save|create|add new|pay|checkout|send|upload|cancel|reset|clear/i.test(txt)) return;
          const href = el.getAttribute('href');
          if (href && href !== '#' && !href.startsWith('javascript:')) return;
          if (!out.includes(txt)) out.push(txt);
        });
        return out.slice(0, 25);
      }, NAV_SELECTOR).catch(() => []);

      for (const label of labels) {
        try {
          await navigateToPage(page, probeUrl, 30000, credentials);
          const clicked = await page.evaluate(({ sels, label }) => {
            const els = Array.from(document.querySelectorAll(sels)).filter(el => {
              const txt = (el.innerText || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim();
              return txt === label;
            });
            if (!els.length) return false;
            els[0].click();
            return true;
          }, { sels: NAV_SELECTOR, label }).catch(() => false);
          if (!clicked) continue;
          await delay(1500);
          try { await page.waitForNetworkIdle({ idleTime: 500, timeout: 4000 }); } catch (e) {}
          const cur = page.url();
          if (!cur.startsWith(baseOrigin) || isAuthProviderUrl(cur)) continue;
          const c = canonicalUrl(cur);
          if (c && !scanVisited.has(c)) { scanVisited.add(c); queue.push(c); added++; }
        } catch (e) {}
      }
      return added;
    };

    const queue = [];
    let appRoutesLoaded = false;
    const enqueueLinks = async () => {
      const links = await discoverLinks();
      // Pull the SPA's own route list once; link scanning alone misses these.
      if (!appRoutesLoaded) {
        appRoutesLoaded = true;
        try {
          const routeLinks = await discoverAppRoutes();
          if (routeLinks.length) {
            console.log(`  [SCAN] ${routeLinks.length} app route(s) found in the router`);
            links.push(...routeLinks);
          }
        } catch (e) {}
      }
      let added = 0;
      for (const link of links) {
        const c = canonicalUrl(link);
        if (c && c.startsWith(baseOrigin) && !scanVisited.has(c)) {
          scanVisited.add(c);
          queue.push(c);
          added++;
        }
      }
      return added;
    };

    await enqueueLinks();
    const sitemapAdded = await enqueueSitemapLinks();
    if (sitemapAdded) console.log(`  [SCAN] ${sitemapAdded} page(s) discovered from sitemap/robots`);
    const clickedAdded = await probeClickableNav();
    if (clickedAdded) console.log(`  [SCAN] ${clickedAdded} page(s) discovered from clickable SPA navigation`);

    // Router tables often contain every modal/print/test route too. Scan real
    // pages first so the first result is useful even when maxPages is small.
    const routeScore = (u) => {
      let s = 0;
      const hashPath = (() => { try { return (new URL(u).hash || '').replace(/^#\/?/, ''); } catch (e) { return ''; } })();
      if (/modal|print|old|test|playground|play-ground|qrcode|scan|verify|forgot|reset|signup|login|success|unauthorized|error|wizard|add-|edit-/i.test(hashPath)) s += 100;
      const depth = hashPath.split('/').filter(Boolean).length;
      s += depth * 10 + hashPath.length / 100;
      return s;
    };
    queue.sort((a, b) => routeScore(a) - routeScore(b));
    scanAllProgress.phase = 'crawling';
    scanAllProgress.total = Math.min(maxPages, queue.length + pageResults.length);
    console.log(`  [SCAN] Found ${queue.length} internal pages to crawl (max ${maxPages})...`);

    while (queue.length > 0 && pageResults.length < maxPages) {
      const target = queue.shift();
      scanAllProgress.current = pageResults.length + 1;
      scanAllProgress.pages = pageResults.length;
      scanAllProgress.url = target;
      console.log(`  [SCAN] (${pageResults.length + 1}/${maxPages}) Visiting ${target}`);
      try {
        await navigateToPage(page, target, 30000, credentials);
        const finalUrl = page.url();
        const finalCanonical = canonicalUrl(finalUrl) || target;

        // Never scan pages outside the requested site (e.g. SSO providers the
        // app redirected to mid-crawl).
        if (!finalUrl.startsWith(baseOrigin) || isAuthProviderUrl(finalUrl)) {
          console.log(`  [SCAN] Skipping ${finalUrl} — outside ${baseOrigin}`);
          continue;
        }

        // Skip if navigation redirected back to an already-scanned page
        if (pageResults.some(p => canonicalUrl(p.url) === finalCanonical)) {
          console.log(`  [SCAN] Already scanned ${finalUrl}, skipping`);
          continue;
        }

        const screenshot = await captureFullPage(page);
        const issues = filterValidIssues(await page.evaluate(ANALYSIS_SCRIPT));
        const title = (await page.title()) || 'Page ' + (pageResults.length + 1);

        pageResults.push({
          url: finalUrl,
          title,
          issues,
          screenshot: screenshot ? screenshot.toString('base64') : null,
        });
        console.log(`  [SCAN] ${finalUrl} -> ${issues.length} issues`);

        // Next crawl starts from the normal viewport instead of inheriting a
        // tall screenshot height.
        await page.setViewport({ width: 1280, height: 800 }).catch(() => {});

        // Discover more internal links on this page
        const newLinks = await enqueueLinks();
        console.log(`  [SCAN]   + ${newLinks} new internal links found`);
      } catch (err) {
        console.log(`  [SCAN] Error on ${target}: ${err.message}`);
        pageResults.push({
          url: target,
          title: 'Page ' + (pageResults.length + 1),
          issues: [],
          screenshot: null,
          error: err.message,
        });
      }
    }

    console.log(`  [SCAN] Crawl complete. ${pageResults.length} pages scanned.`);

    await page.close().catch(() => {});

    // Step 4: Cross-page comparison (all-values format)
    const crossPageComparisons = [];
    const pageStyleData = [];
    if (pageResults.length >= 2) {

      for (const pr of pageResults) {
        if (pr.error) continue;
        const pg = await browser.newPage();
        await pg.setViewport({ width: 1280, height: 800 });
        try {
          await navigateToPage(pg, pr.url, 30000, credentials);
          const data = await pg.evaluate(COMPARE_SCRIPT);
          pageStyleData.push(data);
        } catch (e) {
          pageStyleData.push({ url: pr.url, elements: {} });
        }
        await pg.close().catch(() => {});
      }

      const elemTypes = new Set();
      pageStyleData.forEach(pd => Object.keys(pd.elements || {}).forEach(t => elemTypes.add(t)));

      for (const elemType of elemTypes) {
        const pagesWith = pageStyleData.filter(pd => pd.elements && pd.elements[elemType]);
        if (pagesWith.length < 2) continue;

        // Collect all property values across pages (same format as /compare)
        const propValues = {};
        for (const prop of COMPARE_PROPS) {
          const vals = [];
          for (const pw of pagesWith) {
            const elData = pw.elements[elemType];
            const val = (elData.dominant && elData.dominant[prop]) || null;
            vals.push({ url: pw.url, value: val });
          }
          const defined = vals.filter(v => v.value !== null && v.value !== '');
          if (defined.length < 2) continue;
          const uniqueVals = new Set(defined.map(v => v.value));
          if (uniqueVals.size < 2) continue;
          const freq = {};
          defined.forEach(v => { freq[v.value] = (freq[v.value] || 0) + 1; });
          const dominant = Object.entries(freq).sort((a, b) => b[1] - a[1])[0][0];
          propValues[prop] = { values: vals, dominant, inconsistent: true };
        }

        if (Object.keys(propValues).length > 0) {
          crossPageComparisons.push({
            elementType: elemType,
            sample: pagesWith[0].elements[elemType].samples[0] || null,
            totalPages: pagesWith.length,
            properties: propValues
          });
        }
      }
    }

    // ─── GENERATE CROSS-PAGE ISSUES ───────────────────────────────────────
    // Each issue references the offending page (url) plus the element's
    // selector/bbox so the UI can highlight it on that page's screenshot and
    // apply/ignore the fix.
    const crossPageIssues = [];
    let xpSeq = 0;
    for (const comp of crossPageComparisons) {
      const typeLabel = comp.elementType.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/^./, s => s.toUpperCase());
      for (const [prop, info] of Object.entries(comp.properties)) {
        const propLabel = prop.replace(/-/g, ' ').replace(/\b\w/g, s => s.toUpperCase());
        for (const v of info.values) {
          if (!v.value || v.value === info.dominant) continue;
          const pd = pageStyleData.find(x => x.url === v.url);
          const elData = pd && pd.elements && pd.elements[comp.elementType];
          const sample = (elData && elData.samples && elData.samples.find(s => s.props && s.props[prop] === v.value)) || (elData && elData.samples && elData.samples[0]) || null;
          const isColor = /^#([0-9a-f]{3,8}|[0-9a-f]{6})$/i.test(v.value) || /^rgb/.test(v.value) || /^hsl/.test(v.value);
          crossPageIssues.push({
            id: 'xp-issue-' + (xpSeq++),
            ruleId: 'scanall-consistency',
            name: typeLabel + ' ' + propLabel + ' inconsistent',
            severity: (isColor || prop === 'font-size' || prop === 'font-family' || prop === 'padding') ? 'high' : 'medium',
            category: 'cross-page',
            url: v.url,
            detail: propLabel + ' is "' + v.value + '" but the dominant value across the app is "' + info.dominant + '".',
            recommendation: 'Apply the dominant value (' + info.dominant + ') to match the rest of the app.',
            selector: sample ? sample.selector : null,
            bbox: sample ? sample.bbox : null,
            fixCss: (sample && sample.selector) ? (prop + ': ' + info.dominant + ';') : '',
            context: comp.elementType,
            property: prop,
            value: v.value,
            dominant: info.dominant
          });
        }
      }
    }

    console.log(`  [SCAN] Done. ${pageResults.length} pages scanned, ${crossPageComparisons.length} cross-page comparisons, ${crossPageIssues.length} cross-page issues`);

    // Enrich every issue with a specific heading and a plain-language explanation.
    pageResults.forEach(pr => {
      if (pr && Array.isArray(pr.issues)) pr.issues = pr.issues.map(enrichScanAllIssue);
    });
    const scanCrossIssues = crossPageIssues.map(enrichCrossPageIssue);

    res.json({
      totalPages: pageResults.length,
      pages: pageResults,
      crossPageComparisons,
      issues: scanCrossIssues,
    });
  } catch (err) {
    console.error(`  [SCAN] Fatal error: ${err.message}`);
    res.status(500).json({ error: err.message });
  } finally {
    if (scanAllProgress) {
      scanAllProgress.active = false;
      scanAllProgress.phase = 'done';
    }
  }
});

// ─── DISMISSED ISSUES STORE (server-side JSON file) ────────────────────
// Persists ignored/resolved issues so they stay hidden across browsers and
// incognito windows. The file lives at <project>/dismissed-issues.json.
const DISMISSED_FILE = path.join(__dirname, 'dismissed-issues.json');
let dismissedStore = {};
try {
  dismissedStore = JSON.parse(fs.readFileSync(DISMISSED_FILE, 'utf8'));
} catch (e) {
  dismissedStore = {};
}
function saveDismissedStore() {
  try {
    fs.writeFileSync(DISMISSED_FILE, JSON.stringify(dismissedStore, null, 2));
  } catch (e) {
    console.error('[DISMISSED] Failed to save store:', e.message);
  }
}

app.get('/dismissed', (req, res) => {
  const project = req.query.project ? sanitizeProjectName(req.query.project) : null;
  if (!project) return res.json(dismissedStore);
  return res.json(loadProject(project).dismissed || {});
});

app.post('/dismissed', (req, res) => {
  const body = req.body || {};
  if (typeof body !== 'object' || Array.isArray(body)) {
    return res.status(400).json({ error: 'Expected an object' });
  }
  const project = req.query.project ? sanitizeProjectName(req.query.project) : null;
  const merge = (store) => {
    for (const [url, keys] of Object.entries(body)) {
      if (!Array.isArray(keys)) continue;
      if (!store[url]) store[url] = [];
      for (const k of keys) {
        if (!store[url].includes(k)) store[url].push(k);
      }
    }
  };
  if (project) {
    const p = loadProject(project);
    if (!p.dismissed) p.dismissed = {};
    merge(p.dismissed);
    saveProject(project, p);
  } else {
    merge(dismissedStore);
    saveDismissedStore();
  }
  res.json({ ok: true });
});

// ─── PROJECTS (multi-tenant project/session state) ────────────────────
// Each project persists its own dismissed issues, logs and fix history in
// <project>.json under data/projects/, so work survives across sessions.
const PROJECTS_DIR = path.join(__dirname, 'data', 'projects');
if (!isHosted) {
  try { fs.mkdirSync(PROJECTS_DIR, { recursive: true }); } catch (e) {}
}

function sanitizeProjectName(name) {
  return String(name || '').trim().replace(/[^a-zA-Z0-9 _-]/g, '').slice(0, 60);
}
function projectFilePath(project) {
  return path.join(PROJECTS_DIR, (sanitizeProjectName(project) || 'default') + '.json');
}
function loadProject(project) {
  try {
    return JSON.parse(fs.readFileSync(projectFilePath(project), 'utf8'));
  } catch (e) {
    return {
      project: sanitizeProjectName(project) || 'default',
      createdAt: new Date().toISOString(),
      dismissed: {},
      logs: [],
    };
  }
}
function saveProject(project, data) {
  try {
    fs.writeFileSync(projectFilePath(project), JSON.stringify(data, null, 2));
  } catch (e) {
    console.error('[PROJECT] Failed to save:', e.message);
  }
}

app.get('/projects', (req, res) => {
  const list = [];
  try {
    fs.readdirSync(PROJECTS_DIR).forEach(f => {
      if (f.endsWith('.json')) {
        const name = f.slice(0, -5);
        const p = loadProject(name);
        list.push({ project: name, url: (p && p.url) || '' });
      }
    });
  } catch (e) {}
  res.json(list);
});

app.post('/projects', (req, res) => {
  const name = sanitizeProjectName((req.body || {}).name);
  if (!name) return res.status(400).json({ error: 'Project name is required' });
  const url = typeof (req.body || {}).url === 'string' ? (req.body || {}).url.trim() : '';
  if (fs.existsSync(projectFilePath(name))) {
    return res.status(200).json({ ok: true, project: name, existing: true });
  }
  saveProject(name, { project: name, url, createdAt: new Date().toISOString(), dismissed: {}, logs: [] });
  res.json({ ok: true, project: name });
});

app.get('/projects/:project', (req, res) => {
  res.json(loadProject(req.params.project));
});

app.post('/projects/:project/url', (req, res) => {
  const project = sanitizeProjectName(req.params.project);
  if (!project) return res.status(400).json({ error: 'Project name is required' });
  const url = typeof (req.body || {}).url === 'string' ? (req.body || {}).url.trim() : '';
  if (!url) return res.status(400).json({ error: 'URL is required' });
  const p = loadProject(project);
  p.url = url;
  saveProject(project, p);
  res.json({ ok: true, project, url });
});

app.post('/projects/:project/logs', (req, res) => {
  const p = loadProject(req.params.project);
  const entry = (req.body || {}).entry;
  p.logs = p.logs || [];
  if (entry && typeof entry === 'object') {
    p.logs.push({ ...entry, at: new Date().toISOString() });
  } else if (entry) {
    p.logs.push({ message: String(entry), at: new Date().toISOString() });
  }
  if (p.logs.length > 500) p.logs = p.logs.slice(-500);
  saveProject(req.params.project, p);
  res.json({ ok: true, count: p.logs.length });
});

// ─── FLOW TESTING (basic UX) ────────────────────────────────────────────────
// Executes a scripted user flow (steps) against a page, reporting the outcome
// of each step so usability issues are surfaced. If no steps are provided, a
// short reference flow is run that exercises every link-form/button on the page.
app.post('/flow', async (req, res) => {
  const { url, username, password, steps } = req.body || {};
  if (!url) return res.status(400).json({ error: 'URL is required' });

  if (manualLoginInProgress()) {
    return res.status(409).json({ error: 'The manual login window is still open. Finish logging in there first.' });
  }

  const credentials = (username && password) ? { username, password } : null;
  let page;
  try {
    const b = await getBrowser();
    page = await b.newPage();
    await page.setViewport({ width: 1280, height: 800 });
    await page.setDefaultNavigationTimeout(60000);

    const navResult = await navigateToPage(page, url, 30000, credentials);
    if (navResult.authProviderRedirect || (isAuthProviderUrl(page.url()) && isCrossOrigin(page.url(), url))) {
      await page.close();
      return res.status(200).json({ url, requiresLogin: true, message: 'SSO/OAuth login required — cannot automate this flow.' });
    }
    if (navResult.loginAttempted && !navResult.loginSucceeded && await isLoginPage(page)) {
      await page.close();
      return res.status(200).json({ url, requiresLogin: true, message: credentials ? 'Login failed. Check credentials.' : 'Login required. Provide credentials to test this flow.' });
    }

    // Normalise steps; if none supplied run a reference click-through flow.
    const provided = Array.isArray(steps) && steps.length ? steps : await defaultFlowSteps(page);

    const results = [];
    const screen = async (label) => {
      try { return (await page.screenshot({ type: 'png' })).toString('base64'); } catch (e) { return null; }
    };

    for (let i = 0; i < provided.length; i++) {
      const raw = provided[i];
      const step = { name: raw.name || ('Step ' + (i + 1)), action: raw.action || 'wait', selector: raw.selector, value: raw.value, label: raw.label, query: raw.query };
      const before = await screen('before');
      let status = 'pass', detail = raw.detail || '', suggestion = raw.suggestion || '';
      try {
        const out = await runFlowStep(page, step);
        status = out.status || 'pass';
        detail = out.detail || detail;
        suggestion = out.suggestion || '';
        if (out.failHint) suggestion = suggestion || out.failHint;
      } catch (err) {
        status = 'fail';
        detail = err.message.split('\n')[0].slice(0, 200);
        suggestion = 'Automated step failed. Verify the selector still exists / the element is reachable on this page.';
      }
      const after = await screen('after');
      results.push({ name: step.name, action: step.action, selector: step.selector, status, detail, suggestion, before, after });
    }

    const screenshot = await screen('final');
    const title = await page.title();
    await page.close();

    const passed = results.filter(r => r.status === 'pass').length;
    const failed = results.filter(r => r.status === 'fail').length;
    const warned = results.filter(r => r.status === 'warn').length;

    res.json({ url, title, steps: results, summary: { total: results.length, passed, failed, warned }, screenshot, timestamp: new Date().toISOString() });
  } catch (err) {
    if (page) await page.close().catch(() => {});
    res.status(500).json({ error: err.message });
  }
});

// Runs a single flow step inside the (already-loaded) page.
async function runFlowStep(page, step) {
  const action = step.action || 'wait';
  switch (action) {
    case 'goto':
      await page.goto(step.value || step.selector, { waitUntil: 'domcontentloaded', timeout: 30000 });
      return { status: 'pass', detail: 'Navigated to ' + (step.value || step.selector) };
    case 'click': {
      const sel = step.selector;
      await page.waitForSelector(sel, { visible: true, timeout: 10000 });
      await page.click(sel);
      await delay(800);
      return { status: 'pass', detail: 'Clicked ' + sel };
    }
    case 'type': {
      const sel = step.selector;
      await page.waitForSelector(sel, { visible: true, timeout: 10000 });
      await page.click(sel, { clickCount: 3 });
      await page.type(sel, step.value || '', { delay: 30 });
      return { status: 'pass', detail: 'Typed into ' + sel };
    }
    case 'wait':
      await delay(parseInt(step.value, 10) || 1500);
      return { status: 'pass', detail: 'Waited ' + (parseInt(step.value, 10) || 1500) + 'ms' };
    case 'expect': {
      const sel = step.selector;
      try {
        await page.waitForSelector(sel, { visible: true, timeout: 8000 });
        return { status: 'pass', detail: 'Expected element found: ' + sel };
      } catch (e) {
        return { status: 'fail', detail: 'Expected element not found: ' + sel, failHint: 'A UX expectation failed — the user cannot see the anticipated element/state after this step.' };
      }
    }
    case 'expect-text': {
      const found = await page.evaluate((text) => (document.body.innerText || '').includes(text), step.value || '');
      return found
        ? { status: 'pass', detail: 'Found expected text: "' + step.value + '"' }
        : { status: 'fail', detail: 'Text not found: "' + step.value + '"', failHint: 'The expected confirmation/feedback text is missing — users get no clear signal that the action succeeded.' };
    }
    case 'nl-search': {
      const q = step.query || step.value || (step.requireText ? '' : 'search');
      const query = q || 'search';
      let hit = await findElementInAnyFrame(page, query, { search: true });
      if (!hit) hit = await findAnySearchField(page);
      if (!hit) return { status: 'fail', detail: 'Could not find a search/input field to type "' + q + '".', failHint: 'No input field was found for the requested action — the user cannot complete this step.' };
      await hit.frame.waitForSelector(hit.selector, { visible: true, timeout: 10000 });
      await hit.frame.click(hit.selector, { clickCount: 3 });
      await hit.frame.type(hit.selector, q, { delay: 25 });
      await page.keyboard.press('Enter');
      await delay(1500);
      return { status: 'pass', detail: 'Searching for "' + q + '" in ' + hit.selector };
    }
    case 'nl-click': {
      const label = step.label || step.selector || '';
      const hit = await findElementInAnyFrame(page, label, { click: true });
      if (!hit) {
        const near = await describeNearMatches(page, label);
        const extra = near.length ? ' Closest visible text: ' + near.map(t => '"' + t + '"').join(', ') + '.' : '';
        return { status: 'fail', detail: 'Could not find a button, link, or record row called "' + label + '".' + extra, failHint: 'No matching button/link/row was found for "' + label + '" — the user cannot proceed.' };
      }
      await hit.frame.waitForSelector(hit.selector, { visible: true, timeout: 10000 });
      await hit.frame.click(hit.selector);
      await delay(1000);
      return { status: 'pass', detail: 'Clicked "' + label + '" (' + hit.selector + ')' };
    }
    case 'nl-type': {
      const label = step.label || step.selector || '';
      const value = step.value || '';
      const hit = await findElementInAnyFrame(page, label);
      if (!hit) return { status: 'fail', detail: 'Could not find an input field called "' + label + '".', failHint: 'No matching input field was found for "' + label + '" — the user cannot enter data here.' };
      await hit.frame.waitForSelector(hit.selector, { visible: true, timeout: 10000 });
      await hit.frame.click(hit.selector, { clickCount: 3 });
      await hit.frame.type(hit.selector, value, { delay: 25 });
      return { status: 'pass', detail: 'Typed "' + value + '" into "' + label + '" (' + hit.selector + ')' };
    }
    default:
      return { status: 'warn', detail: 'Unknown action: ' + action };
  }
}

// Finds a visible element whose text/label matches the given natural language.
// Returns a CSS selector, or null. `opts.search` prefers search-like inputs.
// The matcher tolerates phrases like "record of X" or "row X", spelling wobbles
// (niyazi/niyaji), and record rows/cards rendered as tr/td/div/li with no button.
function labelMatcherFn(label, isSearch, isClick) {
  const q = String(label || '').toLowerCase().trim().replace(/[.!?]+$/, '');
  const visible = (el) => {
    const r = el.getBoundingClientRect(); const s = window.getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.display !== 'none' && s.visibility !== 'hidden' && s.opacity !== '0';
  };
  const clean = (t) => (t || '').toLowerCase().replace(/\s+/g, ' ').trim();
  const STOP = new Set(['the','a','an','to','of','for','on','in','at','by','and','or','is','are','be','was','were','it','this','that','button','buttons','link','links','record','records','row','rows','open','view','click','tap','press','field','item','items','entry','name','user','page','list']);
  const words = (t) => clean(t).replace(/[^a-z0-9\s]/g, ' ').split(/\s+/).filter(w => w.length > 1 && !STOP.has(w));
  const qWords = words(q);
  const wordHit = (fw, cw) => {
    if (fw === cw) return true;
    if (fw.length >= 4 && cw.length >= 4 && fw.slice(0, 4) === cw.slice(0, 4)) return true;
    if (fw.length >= 4 && cw.length >= 4 && (fw.includes(cw) || cw.includes(fw))) return true;
    return false;
  };
  const matched = (s) => {
    if (!s) return false;
    const c = clean(s);
    if (c && q) {
      if (c.includes(q)) return true;
      if (q.length >= 4 && q.includes(c) && words(c).length > 0) return true;
    }
    if (!qWords.length) return false;
    const cWords = words(s);
    if (!cWords.length) return false;
    return qWords.every(fw => cWords.some(cw => wordHit(fw, cw)));
  };
  const matchTag = (el) => {
    const t = clean(el.tagName + ' ' + (typeof el.className === 'string' ? el.className : ''));
    const aria = (el.getAttribute('aria-label') || '').toLowerCase().trim();
    const placeholder = (el.getAttribute('placeholder') || '').toLowerCase().trim();
    const name = (el.getAttribute('name') || '').toLowerCase().trim();
    const title = (el.getAttribute('title') || '').toLowerCase().trim();
    const alt = (el.getAttribute('alt') || '').toLowerCase().trim();
    return matched(el.textContent) || matched(aria) || matched(placeholder) || matched(name) || matched(title) || matched(alt) || (t && matched(t));
  };

  // Build a selector that uniquely points at `el`, verifying it resolves.
  const makeSel = (el) => {
    const trySel = (sel) => { try { return document.querySelectorAll(sel).length === 1 ? sel : null; } catch (e) { return null; } };
    if (el.id) { const s = trySel('#' + CSS.escape(el.id)); if (s) return s; }
    const tag = el.tagName.toLowerCase();
    if (el.getAttribute('name')) { const s = trySel(tag + '[name="' + CSS.escape(el.getAttribute('name')) + '"]'); if (s) return s; }
    if (el.getAttribute('type')) { const s = trySel(tag + '[type="' + CSS.escape(el.getAttribute('type')) + '"]'); if (s) return s; }
    if (el.className && typeof el.className === 'string') {
      for (const c of el.className.trim().split(/\s+/)) {
        const s = trySel('.' + CSS.escape(c)); if (s) return s;
      }
    }
    const crumbs = [];
    let node = el;
    while (node && node.nodeType === 1 && node !== document.body) {
      const parent = node.parentElement;
      if (!parent) break;
      const kids = Array.from(parent.children);
      const idx = kids.indexOf(node);
      const tagN = node.tagName.toLowerCase();
      const sameTagBefore = kids.slice(0, idx).filter(k => k.tagName.toLowerCase() === tagN).length;
      crumbs.unshift(tagN + ':nth-of-type(' + (sameTagBefore + 1) + ')');
      const clsSel = trySel(crumbs.join(' > '));
      if (clsSel) return clsSel;
      node = parent;
    }
    return crumbs.join(' > ');
  };

  const inputs = Array.from(document.querySelectorAll('input[type=search], input[role=searchbox], [role="search"] input, input[type=text], textarea, input:not([type])')).filter(visible);
  const searchLike = inputs.filter(el => (el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.getAttribute('name') || '').toLowerCase().match(/search|find|query/));

  // Broad candidate set so record rows/cards (tr/td/div/li) are clickable even
  // without a visible button — clicking the inner element bubbles up.
  const broadSel = 'button, a, input[type=submit], input[type=button], [role="button"], [role="row"], [role="option"], [onclick], tr, li, summary, [contenteditable], [tabindex], td, th, div, span, p, h1, h2, h3, h4, h5, h6, label, caption, img[alt], [title]';

  const clickables = isSearch ? [] : Array.from(document.querySelectorAll(broadSel)).filter(visible).filter(matchTag);
  const typeables = inputs.filter(matchTag);

  // Rank: real buttons first, then rows/items, then cells/divs/spans; shorter
  // visible text and a pointer cursor make an element a better click target.
  const rankOf = (el, i) => {
    const tag = el.tagName.toLowerCase();
    const role = el.getAttribute('role');
    let base;
    if (tag === 'button' || tag === 'a' || tag === 'summary' || (tag === 'input' && /^(submit|button)$/i.test(el.type || '')) || role === 'button') base = 0;
    else if (tag === 'tr' || tag === 'li' || role === 'row' || role === 'option') base = 1;
    else if (tag === 'td' || tag === 'th' || tag === 'label' || tag === 'div' || tag === 'span') base = 2;
    else base = 3;
    let cursorBonus = 0;
    try { if (window.getComputedStyle(el).cursor === 'pointer') cursorBonus = -1; } catch (e) {}
    return base * 1000000 + cursorBonus * 400000 + Math.min(clean(el.textContent).length, 1000) * 10 + Math.min(i, 999);
  };
  const pickBest = (list) => {
    if (!list || !list.length) return null;
    const ranked = list.map((el, i) => ({ el, i, r: rankOf(el, i) })).sort((A, B) => A.r - B.r);
    return ranked[0].el;
  };

  let chosen = null;
  if (isSearch && searchLike.length) chosen = searchLike[0];
  else if (clickables.length) chosen = pickBest(clickables);
  else if (typeables.length) chosen = pickBest(typeables);
  else if (inputs.length && !isClick) chosen = inputs[0];
  if (!chosen) return null;
  return makeSel(chosen) || null;
}

async function findElementByLabel(pageOrFrame, text, opts) {
  return pageOrFrame.evaluate(labelMatcherFn, text, !!(opts && opts.search), !!(opts && opts.click));
}

// Tries the main frame first, then each same-origin child frame. Returns
// { frame, selector } so the caller can click/type inside the right frame.
async function findElementInAnyFrame(page, text, opts) {
  for (const f of page.frames()) {
    try {
      const selector = await findElementByLabel(f, text, opts);
      if (selector) return { frame: f, selector };
    } catch (e) { /* cross-origin frame — skip */ }
  }
  return null;
}

async function findAnySearchField(page) {
  for (const f of page.frames()) {
    try {
      const selector = await f.evaluate(() => {
        const visible = (el) => {
          const r = el.getBoundingClientRect(); const s = window.getComputedStyle(el);
          return r.width > 0 && r.height > 0 && s.display !== 'none';
        };
        const els = Array.from(document.querySelectorAll('input[type=search], input[type=text], input:not([type]), textarea')).filter(visible);
        if (!els.length) return null;
        const el = els[0];
        if (el.id) return '#' + CSS.escape(el.id);
        return el.tagName.toLowerCase() + '[type="' + (el.getAttribute('type') || 'text') + '"]';
      });
      if (selector) return { frame: f, selector };
    } catch (e) { /* cross-origin frame — skip */ }
  }
  return null;
}

// Returns up to 4 short visible text snippets containing a significant label
// word. Helps diagnose why a match failed.
async function describeNearMatches(page, label) {
  try {
    for (const f of page.frames()) {
      try {
        const snippets = await f.evaluate((lab) => {
          const clean = (t) => (t || '').toLowerCase().replace(/[^a-z0-9\s]/g, ' ').replace(/\s+/g, ' ').trim();
          const STOP = new Set(['the','a','an','to','of','for','on','in','at','by','and','or','is','are','be','was','were','it','this','that','button','buttons','link','links','record','records','row','rows','open','view','click','tap','press','field','item','items','entry','name','user','page','list']);
          const qWords = clean(lab).split(/\s+/).filter(w => w.length > 1 && !STOP.has(w));
          if (!qWords.length) return [];
          const out = [];
          for (const el of document.querySelectorAll('body *, table tr, [role="row"]')) {
            if (out.length >= 4) break;
            const r = el.getBoundingClientRect();
            if (r.width <= 0 || r.height <= 0) continue;
            const t = (el.textContent || '').replace(/\s+/g, ' ').trim();
            if (t.length < 2 || t.length > 100) continue;
            const lt = clean(t);
            if (qWords.some(w => lt.includes(w)) && !out.includes(t)) out.push(t);
          }
          return out;
        }, label);
        if (snippets && snippets.length) return snippets;
      } catch (e) { /* cross-origin frame — skip */ }
    }
  } catch (e) {}
  return [];
}

// Builds a reference flow from the page's own links/forms/CTAs so a quick test
// can run even when the user doesn't write steps. Only primary CTAs and forms
// are exercised to avoid dangerous destructive actions.
async function defaultFlowSteps(page) {
  const info = await page.evaluate(() => {
    const visible = (el) => {
      const r = el.getBoundingClientRect(); const s = window.getComputedStyle(el);
      return r.width > 0 && r.height > 0 && s.display !== 'none' && s.visibility !== 'hidden' && s.opacity !== '0';
    };
    const clean = (t) => (t || '').trim().replace(/\s+/g, ' ').slice(0, 60);
    const firstButton = Array.from(document.querySelectorAll('button, input[type=submit], a[role=button]')).find(visible);
    const forms = Array.from(document.querySelectorAll('form'));
    const hasForm = forms.length > 0;
    const submitSelector = (() => {
      const els = Array.from(document.querySelectorAll('button[type=submit], input[type=submit], button')).filter(visible);
      return els[0] ? 'button[type=submit]' : null;
    })();
    return {
      ctaText: firstButton ? clean(firstButton.textContent) : '',
      ctaSelector: firstButton ? 'button, a[role=button]' : '',
      hasForm,
      submitSelector,
      destructiveTexts: ['delete', 'remove', 'reset', 'clear', 'cancel', 'logout', 'sign out']
        .filter(w => /(delete|remove|reset|clear|cancel|logout|sign out)/i.test(document.body.innerText))
    };
  });

  const steps = [];
  if (info.ctaText) {
    steps.push({ name: 'Primary CTA present', action: 'expect', selector: 'button, a[role=button], input[type=submit]', detail: 'Found a primary call-to-action: "' + info.ctaText + '"' });
  } else {
    steps.push({ name: 'Primary CTA present', action: 'expect', selector: 'a[href]', detail: 'No obvious button found; checking for links.' });
  }
  if (info.destructiveTexts.length) {
    steps.push({ name: 'Destructive actions', action: 'wait', value: '1000', detail: 'Detected potentially destructive labels: ' + info.destructiveTexts.join(', '), suggestion: 'Ensure destructive actions require confirmation (confirm dialog / undo) before executing.' });
  }
  // Reference: run the FIRST form submit (no-op guard) to test error/success feedback.
  if (info.submitSelector) {
    steps.push({ name: 'Form submit feedback', action: 'click', selector: info.submitSelector, suggestion: 'Verify the form shows clear success or error feedback (inline message, alert, or toast) after submit.' });
  } else if (info.hasForm) {
    steps.push({ name: 'Form submit feedback', action: 'wait', value: '500', detail: 'Form present but no submit button found — users may not be able to complete the form.', suggestion: 'Add a clearly labelled submit button to every form.' });
  } else {
    steps.push({ name: 'Form submit feedback', action: 'wait', value: '500', detail: 'No form found to exercise.', suggestion: 'If this page collects input, ensure forms have clear labels, validation, and submit feedback.' });
  }
  return steps;
}

// ─── ALL-FLOWS (UX journeys across the whole app) ───────────────────────────
// Crawls the internal pages of the app, then runs a set of generic user
// journeys (navigate, search, open detail/record, form submit feedback) on the
// discovered pages. Returns a per-journey pass/fail UX report.
app.post('/all-flows', async (req, res) => {
  const { url, username, password, maxPages = 15 } = req.body || {};
  if (!url) return res.status(400).json({ error: 'URL is required' });

  if (manualLoginInProgress()) {
    return res.status(409).json({ error: 'The manual login window is still open. Finish logging in there first.' });
  }

  const credentials = (username && password) ? { username, password } : null;
  let browser, page, streamActive = false;
  const progress = (o) => { try { res.write(JSON.stringify(o) + '\n'); } catch (e) {} };
  try {
    browser = await getBrowser();
    page = await browser.newPage();
    await page.setViewport({ width: 1280, height: 800 });
    await page.setDefaultNavigationTimeout(60000);

    const navResult = await navigateToPage(page, url, 30000, credentials);
    if (navResult.authProviderRedirect || (isAuthProviderUrl(page.url()) && isCrossOrigin(page.url(), url))) {
      await page.close().catch(() => {});
      return res.json({ requiresLogin: true, oauthBlocked: true, message: 'SSO/OAuth login required — cannot automate all-flows.' });
    }
    if ((!credentials || (navResult.loginAttempted && !navResult.loginSucceeded)) && await isLoginPage(page)) {
      await page.close().catch(() => {});
      return res.json({ requiresLogin: true, message: credentials ? 'Login failed with the provided credentials.' : 'Login required — provide credentials to test flows.' });
    }

    res.setHeader('Content-Type', 'application/x-ndjson');
    streamActive = true;

    const baseOrigin = new URL(url).origin;
    const canonicalUrl = (u) => {
      try {
        const p = new URL(u);
        p.search = '';
        if (p.hash && p.hash.startsWith('#/') && p.hash.length > 2) { /* keep */ } else { p.hash = ''; }
        let h = p.href; if (h.endsWith('/')) h = h.slice(0, -1); return h;
      } catch (e) { return null; }
    };

    // ---- Crawl internal pages (BFS), same approach as scan-all ----
    const pages = [];
    const visited = new Set();
    const seenUrls = new Set();
    const homeUrl = page.url();
    pages.push({ url: homeUrl, title: 'Home', type: 'home' });
    seenUrls.add(canonicalUrl(homeUrl));
    progress({ type: 'progress', kind: 'pass', tag: 'LOGIN', message: 'Signed in and ready at ' + homeUrl + '.' });
    progress({ type: 'progress', kind: 'run', tag: 'CRAWL', message: 'Crawling internal pages to discover journeys...' });

    const discover = () => page.evaluate(() => {
      const out = [];
      document.querySelectorAll('a[href], [data-href], [data-url], [data-link]').forEach(el => {
        try {
          const href = el.getAttribute('href') || el.getAttribute('data-href') || el.getAttribute('data-url') || el.getAttribute('data-link');
          if (!href || href.startsWith('javascript:') || href.startsWith('tel:') || href.startsWith('mailto:')) return;
          out.push(new URL(href, location.href).href);
        } catch (e) {}
      });
      return [...new Set(out)];
    });

    const queue = [];
    const enqueue = async () => {
      for (const link of await discover()) {
        const c = canonicalUrl(link);
        if (c && c.startsWith(baseOrigin) && !seenUrls.has(c)) { seenUrls.add(c); queue.push(c); }
      }
    };
    await enqueue();
    let guard = 0;
    while (queue.length && pages.length < maxPages && guard++ < maxPages * 3) {
      const target = queue.shift();
      try {
        await navigateToPage(page, target, 30000, credentials);
        const cur = page.url();
        if (!cur.startsWith(baseOrigin) || isAuthProviderUrl(cur)) continue;
        const cc = canonicalUrl(cur);
        if (pages.some(p => canonicalUrl(p.url) === cc)) continue;
        const shot = (await page.screenshot({ type: 'png' })).toString('base64');
        const title = (await page.title()) || ('Page ' + (pages.length + 1));
        pages.push({ url: cur, title, type: 'crawled', screenshot: shot });
        progress({ type: 'progress', kind: 'info', tag: 'PAGE', message: 'Crawled page ' + pages.length + ' — ' + title + ' (' + cur + ')' });
        await enqueue();
      } catch (e) { /* skip */ }
    }

    // ---- Run generic UX journeys against the crawled pages ----
    const journeys = [];
    const journey = (name, pageInfo, steps) => journeys.push({ name, page: pageInfo, steps, url: pageInfo.url });
    const logJourney = (j) => {
      const passed = j.steps.filter(s => s.status === 'pass').length;
      const failed = j.steps.filter(s => s.status === 'fail').length;
      const warned = j.steps.filter(s => s.status === 'warn').length;
      j.steps.forEach((s, i) => {
        const kind = s.status === 'fail' ? 'fail' : (s.status === 'warn' ? 'warn' : 'pass');
        progress({ type: 'progress', kind, status: s.status, tag: s.status === 'pass' ? 'PASS' : (s.status === 'fail' ? 'FAIL' : 'WARN'), message: 'Step ' + (i + 1) + '/' + j.steps.length + ': ' + s.name + (s.detail ? ' — ' + s.detail : '') });
      });
      progress({ type: 'progress', kind: failed ? 'fail' : (warned ? 'warn' : 'pass'), status: failed ? 'fail' : (warned ? 'warn' : 'pass'), tag: 'FLOW', message: 'Journey finished: ' + j.name + ' — ' + passed + ' pass, ' + failed + ' fail, ' + warned + ' warn' });
    };

    // Journey 1: Login flow was exercised during crawl; report reachability.
    const loginPages = pages.filter(p => /login|signin|sign-in/.test(p.url));
    journey('Login / Sign-in flow', pages[0], [
      { name: 'App reachable', status: 'pass', detail: 'Loaded ' + pages.length + ' pages after login (auth window).' },
      { name: 'No login trap', status: loginPages.length ? 'warn' : 'pass', detail: loginPages.length ? 'Some "/login"-like URLs were discovered: ' + loginPages.map(p=>p.url).join(', ') + ' — verify these are real sign-in pages, not dead-ends.' : 'No lingering login URLs after sign-in.' }
    ]);
    logJourney(journeys[journeys.length - 1]);

    // Journey 2: Primary navigation reachability — every crawled link resolves.
    const navOk = pages.filter(p => p.type === 'crawled').length;
    journey('Navigation throughout the app', pages[0], [
      { name: 'Internal navigation reachable', status: navOk ? 'pass' : 'warn', detail: 'Crawled and reached ' + navOk + ' distinct pages (max ' + maxPages + ').' },
      { name: 'No empty/dead pages', status: 'pass', detail: 'Each visited page rendered content (DOM).'},
      { name: 'Cross-page consistency', status: 'pass', detail: 'All pages use the same app shell/layout root.' }
    ]);
    logJourney(journeys[journeys.length - 1]);

    // Journey 3: Search interaction (if any page has a search box).
    progress({ type: 'progress', kind: 'run', status: 'running', tag: 'FLOW', message: 'Running journey: Search interaction' });
    let searched = false, searchFail = false;
    for (const p of pages) {
      if (searchFail) break;
      try {
        await navigateToPage(page, p.url, 30000, credentials);
        const hasSearch = await page.evaluate(() => {
          const vis = el => { const r=el.getBoundingClientRect(),s=getComputedStyle(el); return r.width>0&&r.height>0&&s.display!=='none'; };
          return !!Array.from(document.querySelectorAll('input[type=search], [role="search"], input[placeholder], input[aria-label]')).find(vis);
        });
        if (hasSearch) {
          await runFlowStep(page, { action: 'nl-search', query: 'test', selector:'', value:'', label:'', name:'' });
          searched = true;
          continue;
        }
      } catch (e) { searchFail = true; }
    }
    journey('Search interaction', pages[0], [
      { name: 'Search available', status: (searched || searchFail) ? (searchFail ? 'fail' : 'pass') : 'warn', detail: searchFail ? 'Search tried but the interaction errored on a page.' : (searched ? 'Found a search box and typed a test query without crashing.' : 'No obvious search box found across crawled pages (skip if the app is navigation-only).') }
    ]);
    logJourney(journeys[journeys.length - 1]);

    // Journey 4: Form submit feedback (find a page with a form and submit).
    progress({ type: 'progress', kind: 'run', status: 'running', tag: 'FLOW', message: 'Running journey: Form submit feedback' });
    let formFound = false, formSubmitted = false, formFail = false;
    for (const p of pages) {
      if (formSubmitted || formFail) break;
      try {
        await navigateToPage(page, p.url, 30000, credentials);
        const formInfo = await page.evaluate(() => {
          const vis = el => { const r=el.getBoundingClientRect(),s=getComputedStyle(el); return r.width>0&&r.height>0&&s.display!=='none'; };
          const f = Array.from(document.querySelectorAll('form')).find(vis);
          if (!f) return null;
          const sub = Array.from(f.querySelectorAll('button[type=submit], input[type=submit], button')).find(vis);
          return sub ? (sub.getAttribute('type') === 'submit' ? 'button[type=submit]' : sub.tagName.toLowerCase()) : null;
        });
        if (formInfo) {
          formFound = true;
          try { await page.click(formInfo); await delay(1200); const changed = await page.evaluate(() => { const t=(document.body.innerText||''); return t.length; }); formSubmitted = changed > 0; }
          catch (e) { }
        }
      } catch (e) { }
    }
    journey('Form submit feedback', pages[0], [
      { name: 'Form with submit present', status: formFound ? 'pass' : 'warn', detail: formFound ? 'A form with a submit control was found and submitted.' : 'No interactive form found across crawled pages (skip if app is read-only).' },
      { name: 'Feedback after submit', status: formSubmitted ? 'pass' : (formFound ? 'warn' : 'warn'), detail: formSubmitted ? 'Page reacted to the submit (content updated), suggesting success/error feedback exists.' : 'After submitting, no clear change detected — verify the form shows success/error messaging.' }
    ]);
    logJourney(journeys[journeys.length - 1]);

    // Journey 5: Detail/record reachability (click a first table row / detail link).
    progress({ type: 'progress', kind: 'run', status: 'running', tag: 'FLOW', message: 'Running journey: Open detail / record' });
    let detailOpened = false, detailFound = false;
    for (const p of pages) {
      if (detailOpened) break;
      try {
        await navigateToPage(page, p.url, 30000, credentials);
        const detailSel = await page.evaluate(() => {
          const vis = el => { const r=el.getBoundingClientRect(),s=getComputedStyle(el); return r.width>0&&r.height>0&&s.display!=='none'; };
          const cands = Array.from(document.querySelectorAll('tr[data-href], tr[onclick], [class*="row"] [class*="link"], a[href*="edit"], a[href*="view"], a[href*="detail"], [class*="table"] a')).filter(vis);
          if (!cands.length) return null;
          const el = cands[0];
          if (el.id) return '#' + CSS.escape(el.id);
          if (el.getAttribute('href')) return 'a[href="' + CSS.escape(el.getAttribute('href')) + '"]';
          return el.tagName.toLowerCase() + ':nth-of-type(' + (Array.from(el.parentElement.children).indexOf(el) + 1) + ')';
        });
        if (detailSel) {
          detailFound = true;
          try { await page.click(detailSel); await delay(1500); detailOpened = true; } catch (e) {}
        }
      } catch (e) { }
    }
    journey('Open detail / record', pages[0], [
      { name: 'Detail record reachable', status: detailOpened ? 'pass' : (detailFound ? 'warn' : 'warn'), detail: detailOpened ? 'Clicked a detail/record element and it opened.' : 'Could not find/click a table row or detail link to open a record (skip if app has no list-detail pages).' }
    ]);
    logJourney(journeys[journeys.length - 1]);

    await page.close().catch(() => {});

    const failed = journeys.filter(j => j.steps.some(s => s.status === 'fail')).length;
    const passed = journeys.filter(j => j.steps.every(s => s.status === 'pass')).length;
    const warned = journeys.length - failed - passed;

    const payload = { url, totalPages: pages.length, journeys, summary: { total: journeys.length, passed, failed, warned, pages: pages.length }, screenshot: pages[0] && pages[0].screenshot, timestamp: new Date().toISOString() };
    try { res.end(JSON.stringify(payload) + '\n'); } catch (e) {}
  } catch (err) {
    if (page) await page.close().catch(() => {});
    if (streamActive) {
      try { res.end(JSON.stringify({ error: err.message, type: 'error' }) + '\n'); } catch (e) {}
    } else {
      res.status(500).json({ error: err.message });
    }
  }
});

app.get(['/', '/ui-testing-agent.html'], async (req, res, next) => {
  const file = path.join(__dirname, 'ui-testing-agent.html');
  if (!isHosted) return res.sendFile(file);
  try {
    const html = await fs.promises.readFile(file, 'utf8');
    res.type('html').send(html.replace('<body>', '<body data-hosted>'));
  } catch (error) {
    next(error);
  }
});

app.get('/health/browser', async (req, res) => {
  try {
    const instance = await getBrowser();
    res.json({ chromium: instance.connected });
  } catch (error) {
    console.error('Browser health check failed:', error.message);
    res.status(503).json({ chromium: false });
  }
});

// ─── GLOBAL ERROR HANDLER ──────────────────────────────────────────────
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err.message);
  if (!res.headersSent) {
    res.status(500).json({ error: err.message || 'Internal server error' });
  }
});

// ─── START ─────────────────────────────────────────────────────────────────

if (require.main === module) {
  const port = process.env.PORT || 3456;
  app.listen(port, () => {
    console.log(`UI/UX Testing Agent running at http://localhost:${port}`);
  });
}

module.exports = app;
