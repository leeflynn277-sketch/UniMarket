/* ============================================================
   Campus Market — auth routes
   POST /api/auth/signup
   POST /api/auth/login
   GET  /api/auth/me
   ============================================================ */
'use strict';

const db = require('../lib/db');
const { hashPassword, verifyPassword, signToken } = require('../lib/auth');
const { HttpError, sendJson, requireAuth } = require('../lib/http-helpers');
const { publicUser } = require('../lib/format');
const { persistImages } = require('../lib/uploads');

function isValidEmail(email) {
  return typeof email === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function isValidStudentId(studentId) {
  return typeof studentId === 'string' && /^UEB\d{7}$/i.test(studentId.trim());
}

function register(router) {
  router.post('/api/auth/signup', async (req, res) => {
    const body = req.body || {};
    const name = (body.name || '').trim();
    const email = (body.email || '').trim().toLowerCase();
    const studentId = (body.studentId || '').trim().toUpperCase();
    const password = body.password || '';

    if (!name) throw new HttpError(400, 'Please enter your full name.');
    if (!studentId) throw new HttpError(400, 'Please enter your student ID.');
    if (!isValidStudentId(studentId)) throw new HttpError(400, 'Student ID must be 10 characters and start with UEB followed by 7 digits.');
    if (!isValidEmail(email)) throw new HttpError(400, 'Please enter a valid email address.');
    if (!password || password.length < 6) throw new HttpError(400, 'Password must be at least 6 characters.');

    const existing = db
      .prepare('SELECT id FROM users WHERE email = ? OR student_id = ?')
      .get(email, studentId);
    if (existing) throw new HttpError(409, 'An account with that email or student ID already exists.');

    const passwordHash = hashPassword(password);
    const info = db
      .prepare('INSERT INTO users (name, email, student_id, password_hash, role, account_status, can_sell) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(name, email, studentId, passwordHash, 'user', 'pending', 0);

    const userRow = db.prepare('SELECT * FROM users WHERE id = ?').get(info.lastInsertRowid);

    db.prepare(
      `INSERT INTO notifications (user_id, type, icon, title, body, link) VALUES (?, 'welcome', '🎉', 'Welcome to Campus Market!', 'Your account is waiting for admin approval before you can list items.', 'sell.html')`
    ).run(info.lastInsertRowid);

    const token = signToken({ uid: userRow.id });
    sendJson(res, 201, { token, user: publicUser(userRow) });
  });

  router.post('/api/auth/login', async (req, res) => {
    const body = req.body || {};
    const identifier = (body.identifier || '').trim();
    const password = body.password || '';
    const normalizedIdentifier = identifier.toLowerCase();

    if (!identifier) throw new HttpError(400, 'Please enter your email or student ID.');
    if (!isValidEmail(identifier) && !isValidStudentId(identifier)) {
      throw new HttpError(400, 'Please enter a valid email address or student ID (UEB followed by 7 digits).');
    }

    const userRow = db
      .prepare('SELECT * FROM users WHERE lower(email) = ? OR lower(student_id) = ?')
      .get(normalizedIdentifier, normalizedIdentifier);

    if (!userRow || !verifyPassword(password, userRow.password_hash)) {
      throw new HttpError(401, 'No account matches that email/student ID and password.');
    }

    if (userRow.account_status === 'suspended') {
      throw new HttpError(403, 'This account has been suspended. Contact an administrator for help.');
    }

    const token = signToken({ uid: userRow.id });
    sendJson(res, 200, { token, user: publicUser(userRow) });
  });

  router.get('/api/auth/me', async (req, res) => {
    const auth = requireAuth(req);
    const userRow = db.prepare('SELECT * FROM users WHERE id = ?').get(auth.uid);
    if (!userRow) throw new HttpError(401, 'Session is no longer valid.');
    sendJson(res, 200, { user: publicUser(userRow) });
  });

  router.post('/api/auth/profile-picture', async (req, res) => {
    const auth = requireAuth(req);
    const body = req.body || {};
    const image = body.image;

    if (typeof image !== 'string' || !image.trim()) {
      throw new HttpError(400, 'Please choose an image to upload.');
    }

    const [savedImage] = persistImages([image]);
    db.prepare('UPDATE users SET avatar_url = ? WHERE id = ?').run(savedImage || image, auth.uid);
    const userRow = db.prepare('SELECT * FROM users WHERE id = ?').get(auth.uid);
    sendJson(res, 200, { user: publicUser(userRow) });
  });
}

module.exports = { register };
