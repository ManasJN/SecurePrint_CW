/**
 * SecurePrint — Node.js Express Backend
 * =======================================
 * Handles: session management, OTP validation,
 * encrypted file storage, activity logging.
 * Server NEVER sees plaintext files (E2EE enforced on client).
 *
 * Install: npm install express multer crypto uuid helmet cors dotenv
 * Run:     node server.js
 */

require('dotenv').config();
const express    = require('express');
const multer     = require('multer');
const crypto     = require('crypto');
const { v4: uuidv4 } = require('uuid');
const helmet     = require('helmet');
const cors       = require('cors');
const path       = require('path');
const fs         = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;

// ─── Security Middleware ───────────────────────────────────
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "https://fonts.googleapis.com", "https://cdnjs.cloudflare.com"],
      styleSrc:  ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc:   ["'self'", "https://fonts.gstatic.com"],
      imgSrc:    ["'self'", "blob:", "data:"],
      frameSrc:  ["'self'", "blob:"]
    }
  },
  crossOriginEmbedderPolicy: false
}));

app.use(cors({
  origin: process.env.ALLOWED_ORIGIN || 'http://localhost:3000',
  credentials: true
}));

app.use(express.json({ limit: '25mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ─── In-Memory Session Store (use Redis in production) ────
// Schema: { sessionId -> Session }
const sessions = new Map();

/**
 * Session Object Structure:
 * {
 *   id: string,                  // UUIDv4
 *   otpHash: string,             // PBKDF2 hash of OTP (never store raw OTP)
 *   otpSalt: string,             // random salt for PBKDF2
 *   encryptedFileId: string,     // filename on disk (ciphertext only)
 *   iv: string,                  // hex-encoded IV (public, needed for decryption)
 *   fileHash: string,            // SHA-256 of original file for integrity
 *   filename: string,            // original filename
 *   fileSize: number,
 *   expiresAt: number,           // Unix timestamp ms
 *   used: boolean,               // OTP consumed flag
 *   printCount: number,          // must stay at 0 until printed, max 1
 *   deviceFingerprint: string,   // optional: bind to first device
 *   createdAt: number,
 *   accessLog: Array             // activity events
 * }
 */

// ─── File Storage (ciphertext only) ───────────────────────
const UPLOAD_DIR = path.join(__dirname, 'secure_vault');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { mode: 0o700 });

// Multer: store as buffer, validate, then write to disk
const storage = multer.memoryStorage();
const upload = multer({
  storage,
  limits: { fileSize: 21 * 1024 * 1024 }, // 21MB (encrypted is slightly larger)
  fileFilter: (req, file, cb) => {
    // We accept any binary (ciphertext doesn't have a meaningful MIME)
    cb(null, true);
  }
});

// ─── Rate Limiting (simple in-memory) ─────────────────────
const rateLimitMap = new Map(); // IP → [timestamps]
function rateLimit(ip, maxReqs = 10, windowMs = 60000) {
  const now = Date.now();
  const times = (rateLimitMap.get(ip) || []).filter(t => now - t < windowMs);
  if (times.length >= maxReqs) return false;
  times.push(now);
  rateLimitMap.set(ip, times);
  return true;
}

// ─── OTP Hashing (PBKDF2) ─────────────────────────────────
async function hashOTP(otp, salt) {
  return new Promise((res, rej) => {
    crypto.pbkdf2(otp, salt, 100000, 32, 'sha256', (err, derived) => {
      if (err) rej(err); else res(derived.toString('hex'));
    });
  });
}

function generateSalt() { return crypto.randomBytes(32).toString('hex'); }

// ─── Secure file delete (overwrite before unlink) ─────────
function secureDelete(filePath) {
  try {
    const size = fs.statSync(filePath).size;
    const fd = fs.openSync(filePath, 'r+');
    // Overwrite with random bytes 3 passes (DoD-style simplified)
    for (let i = 0; i < 3; i++) {
      const buf = crypto.randomBytes(size);
      fs.writeSync(fd, buf, 0, size, 0);
      fs.fsyncSync(fd);
    }
    fs.closeSync(fd);
    fs.unlinkSync(filePath);
    return true;
  } catch (e) {
    // Fallback: just unlink
    try { fs.unlinkSync(filePath); } catch {}
    return false;
  }
}

// ─── Session cleanup (TTL enforcement) ────────────────────
setInterval(() => {
  const now = Date.now();
  for (const [id, session] of sessions.entries()) {
    if (now > session.expiresAt) {
      // Destroy file if still exists
      if (session.encryptedFileId) {
        const fp = path.join(UPLOAD_DIR, session.encryptedFileId);
        if (fs.existsSync(fp)) secureDelete(fp);
      }
      sessions.delete(id);
      console.log(`[CLEANUP] Expired session ${id.slice(0,8)} destroyed`);
    }
  }
}, 10000); // Check every 10s

// ═══════════════════════════════════════════════════════════
//  API ROUTES
// ═══════════════════════════════════════════════════════════

/**
 * POST /api/upload
 * Body: multipart/form-data
 *   - encryptedFile: binary (AES-256-GCM ciphertext)
 *   - iv: hex string (12 bytes)
 *   - fileHash: hex string (SHA-256 of original)
 *   - filename: original filename
 *   - otp: 6-digit string (plaintext, hashed immediately on receipt)
 *   - expiresIn: seconds (default 60)
 */
app.post('/api/upload', upload.single('encryptedFile'), async (req, res) => {
  const ip = req.ip;

  // Rate limiting
  if (!rateLimit(ip, 5, 60000)) {
    return res.status(429).json({ error: 'Too many requests. Try again in a minute.' });
  }

  try {
    const { iv, fileHash, filename, otp, expiresIn = 60 } = req.body;

    // Validate inputs
    if (!req.file || !iv || !fileHash || !filename || !otp) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    if (!/^[0-9]{6}$/.test(otp)) {
      return res.status(400).json({ error: 'Invalid OTP format' });
    }

    if (!/^[a-f0-9]{24}$/.test(iv)) {
      return res.status(400).json({ error: 'Invalid IV' });
    }

    if (!/^[a-f0-9]{64}$/.test(fileHash)) {
      return res.status(400).json({ error: 'Invalid file hash' });
    }

    // Hash the OTP immediately — never store plaintext OTP
    const otpSalt = generateSalt();
    const otpHash = await hashOTP(otp, otpSalt);

    // Save encrypted file to disk
    const fileId = uuidv4() + '.enc';
    const filePath = path.join(UPLOAD_DIR, fileId);
    fs.writeFileSync(filePath, req.file.buffer, { mode: 0o600 });

    // Create session
    const sessionId = uuidv4();
    const ttl = Math.min(Math.max(parseInt(expiresIn), 30), 300); // 30–300s
    const expiresAt = Date.now() + ttl * 1000;

    const session = {
      id: sessionId,
      otpHash,
      otpSalt,
      encryptedFileId: fileId,
      iv,
      fileHash,
      filename: path.basename(filename).slice(0, 255),
      fileSize: req.file.size,
      expiresAt,
      used: false,
      printCount: 0,
      deviceFingerprint: null,
      createdAt: Date.now(),
      accessLog: [
        { time: Date.now(), event: 'SESSION_CREATED', ip }
      ]
    };

    sessions.set(sessionId, session);

    console.log(`[UPLOAD] Session ${sessionId.slice(0,8)} created for ${path.basename(filename)}`);

    res.json({
      success: true,
      sessionId,
      expiresAt,
      iv // IV is not secret; needed for decryption
    });

  } catch (err) {
    console.error('[UPLOAD ERROR]', err);
    res.status(500).json({ error: 'Upload failed' });
  }
});

/**
 * POST /api/verify-otp
 * Body: { sessionId, otp, deviceFingerprint? }
 * Returns: { valid: bool, encryptedFileUrl?, iv?, fileHash? }
 */
app.post('/api/verify-otp', async (req, res) => {
  const ip = req.ip;

  // Strict rate limit for OTP endpoint (prevent brute force)
  if (!rateLimit(ip, 5, 60000)) {
    return res.status(429).json({ error: 'Too many OTP attempts. Locked for 60s.' });
  }

  const { sessionId, otp, deviceFingerprint } = req.body;

  if (!sessionId || !otp) {
    return res.status(400).json({ error: 'Missing sessionId or OTP' });
  }

  const session = sessions.get(sessionId);

  // Session not found
  if (!session) {
    return res.status(404).json({ valid: false, error: 'Session not found or expired' });
  }

  // OTP already used (replay attack prevention)
  if (session.used) {
    session.accessLog.push({ time: Date.now(), event: 'OTP_REPLAY_BLOCKED', ip });
    return res.status(403).json({ valid: false, error: 'OTP already used' });
  }

  // Session expired
  if (Date.now() > session.expiresAt) {
    session.accessLog.push({ time: Date.now(), event: 'EXPIRED_OTP_ATTEMPT', ip });
    return res.status(403).json({ valid: false, error: 'Session expired' });
  }

  // Device binding: if a device has already accessed, block others
  if (session.deviceFingerprint && deviceFingerprint && session.deviceFingerprint !== deviceFingerprint) {
    session.accessLog.push({ time: Date.now(), event: 'DEVICE_MISMATCH_BLOCKED', ip });
    return res.status(403).json({ valid: false, error: 'Device mismatch' });
  }

  // Verify OTP (constant-time comparison via re-hash)
  try {
    const computedHash = await hashOTP(otp, session.otpSalt);
    const valid = crypto.timingSafeEqual(
      Buffer.from(computedHash, 'hex'),
      Buffer.from(session.otpHash, 'hex')
    );

    if (!valid) {
      session.accessLog.push({ time: Date.now(), event: 'INVALID_OTP', ip });
      console.log(`[OTP_FAIL] Session ${sessionId.slice(0,8)} — bad OTP from ${ip}`);
      return res.json({ valid: false, error: 'Invalid OTP' });
    }

    // Bind device
    if (!session.deviceFingerprint && deviceFingerprint) {
      session.deviceFingerprint = deviceFingerprint;
    }

    // Mark OTP as used immediately (prevents replay in race conditions)
    session.used = true;
    session.accessLog.push({ time: Date.now(), event: 'OTP_VERIFIED', ip });

    console.log(`[OTP_OK] Session ${sessionId.slice(0,8)} verified`);

    res.json({
      valid: true,
      sessionId,
      iv: session.iv,
      fileHash: session.fileHash,
      filename: session.filename,
      // Return a short-lived download token (10s TTL)
      downloadToken: generateDownloadToken(sessionId)
    });

  } catch (err) {
    console.error('[VERIFY ERROR]', err);
    res.status(500).json({ error: 'Verification failed' });
  }
});

// Download tokens (prevent direct URL guessing)
const downloadTokens = new Map();
function generateDownloadToken(sessionId) {
  const token = crypto.randomBytes(32).toString('hex');
  downloadTokens.set(token, { sessionId, expiresAt: Date.now() + 10000 });
  return token;
}

/**
 * GET /api/file/:token
 * Returns: encrypted file binary (ciphertext)
 * Token is single-use and expires in 10 seconds
 */
app.get('/api/file/:token', (req, res) => {
  const tokenData = downloadTokens.get(req.params.token);

  if (!tokenData || Date.now() > tokenData.expiresAt) {
    downloadTokens.delete(req.params.token);
    return res.status(403).json({ error: 'Invalid or expired download token' });
  }

  const session = sessions.get(tokenData.sessionId);
  if (!session) {
    return res.status(404).json({ error: 'Session not found' });
  }

  downloadTokens.delete(req.params.token); // Single-use token

  const filePath = path.join(UPLOAD_DIR, session.encryptedFileId);
  if (!fs.existsSync(filePath)) {
    return res.status(404).json({ error: 'File not found' });
  }

  // Send encrypted ciphertext — no download headers
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Disposition', 'inline'); // Not 'attachment'!

  fs.createReadStream(filePath).pipe(res);
  session.accessLog.push({ time: Date.now(), event: 'FILE_DOWNLOADED_CIPHERTEXT', ip: req.ip });
});

/**
 * POST /api/print-confirm
 * Body: { sessionId }
 * Triggers secure file deletion after print confirmation
 */
app.post('/api/print-confirm', (req, res) => {
  const { sessionId } = req.body;
  const session = sessions.get(sessionId);

  if (!session) {
    return res.status(404).json({ error: 'Session not found' });
  }

  if (session.printCount >= 1) {
    session.accessLog.push({ time: Date.now(), event: 'PRINT_QUOTA_EXCEEDED', ip: req.ip });
    return res.status(403).json({ error: 'Print quota exceeded' });
  }

  session.printCount++;
  session.accessLog.push({ time: Date.now(), event: 'PRINT_CONFIRMED', ip: req.ip });

  // Secure-delete the encrypted file
  const filePath = path.join(UPLOAD_DIR, session.encryptedFileId);
  const deleted = secureDelete(filePath);
  session.encryptedFileId = null;

  console.log(`[PRINT] Session ${sessionId.slice(0,8)} — file securely deleted: ${deleted}`);

  // Invalidate session (but keep in map for status queries briefly)
  session.used = true;
  setTimeout(() => sessions.delete(sessionId), 30000);

  res.json({ success: true, deleted });
});

/**
 * GET /api/session/:id/status
 * Returns session status (no sensitive data)
 */
app.get('/api/session/:id/status', (req, res) => {
  const session = sessions.get(req.params.id);
  if (!session) return res.status(404).json({ error: 'Not found' });

  res.json({
    id: session.id,
    filename: session.filename,
    used: session.used,
    printCount: session.printCount,
    expiresAt: session.expiresAt,
    createdAt: session.createdAt,
    active: Date.now() < session.expiresAt && !session.used,
    fileExists: session.encryptedFileId ? fs.existsSync(path.join(UPLOAD_DIR, session.encryptedFileId)) : false
  });
});

/**
 * DELETE /api/session/:id
 * Revoke and destroy a session + file
 */
app.delete('/api/session/:id', (req, res) => {
  const session = sessions.get(req.params.id);
  if (!session) return res.status(404).json({ error: 'Not found' });

  if (session.encryptedFileId) {
    const fp = path.join(UPLOAD_DIR, session.encryptedFileId);
    if (fs.existsSync(fp)) secureDelete(fp);
  }

  sessions.delete(req.params.id);
  console.log(`[REVOKE] Session ${req.params.id.slice(0,8)} revoked`);

  res.json({ success: true });
});

// ─── Start Server ─────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`
╔═══════════════════════════════════════╗
║         SecurePrint Server            ║
║  Running on http://localhost:${PORT}     ║
║  E2EE | AES-256-GCM | OTP Secured    ║
╚═══════════════════════════════════════╝
  `);
});

module.exports = app;
