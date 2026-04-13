# 🔐 SecurePrint

> Secure PDF sharing and one-time printing system for cyber cafés

A final-year BTech demonstration project implementing end-to-end encryption, OTP-based access control, and secure one-time printing for untrusted environments.

---

## 📁 Project Structure

```
SecurePrint/
├── index.html          ← Complete frontend (standalone, works without backend)
├── server.js           ← Node.js/Express backend
├── package.json
├── .env.example
├── secure_vault/       ← Auto-created: stores encrypted ciphertext only
└── README.md
```

---

## ⚡ Quick Start

### Option A — Frontend Only (Demo Mode)
Just open `index.html` in any modern browser. Everything runs in-browser using the Web Crypto API.

### Option B — Full Stack

```bash
# 1. Install dependencies
npm install

# 2. Copy environment config
cp .env.example .env

# 3. Start server
npm start
# → http://localhost:3000

# 4. Open index.html or visit http://localhost:3000
```

---

## 🔐 Security Architecture

### 1. End-to-End Encryption (E2EE)

```
User selects PDF
     │
     ▼
[BROWSER] Compute SHA-256 hash of original file
     │
     ▼
[BROWSER] Generate AES-256-GCM key via Web Crypto API
          (crypto.subtle.generateKey)
     │
     ▼
[BROWSER] Encrypt PDF → ciphertext
          (crypto.subtle.encrypt with random 96-bit IV)
     │
     ▼
[NETWORK] Send ONLY: ciphertext + IV + hash + OTP
     │
     ▼
[SERVER]  Store ciphertext on disk (secure_vault/)
          Hash OTP with PBKDF2 (100,000 iterations)
          Server NEVER sees plaintext file
```

**Key insight**: The AES-256 key never leaves the browser. The server only stores encrypted bytes. Even if the server is compromised, the data is unreadable.

### 2. Integrity Verification (SHA-256)

```javascript
// Browser computes before encryption:
const hashBuf = await crypto.subtle.digest('SHA-256', fileArrayBuffer);

// After decryption, browser re-computes and compares:
const verified = hexOf(await crypto.subtle.digest('SHA-256', decryptedBuf));
if (verified !== storedHash) throw new Error('Integrity check failed!');
```

This detects any tampering with the encrypted file.

### 3. OTP Generation & Validation

- **6-digit OTP** generated using `crypto.getRandomValues()` (CSPRNG)
- **60-second expiration** enforced on both client and server
- **PBKDF2-hashed** on server (100,000 iterations, SHA-256, 32-byte output)
- **Constant-time comparison** via `crypto.timingSafeEqual()` (prevents timing attacks)
- **Single-use flag**: set to `used = true` immediately upon first valid verification
- **Replay attack prevention**: expired or used OTPs are permanently rejected

### 4. Print Control

- `window.print()` triggered only by the secure print button
- `printCount` tracked (max 1)
- After print → session flagged → file securely wiped
- Right-click disabled, keyboard shortcuts blocked (Ctrl+S, Ctrl+U, F12)
- PDF shown in `<iframe>` with `sandbox` attributes and `#toolbar=0`

### 5. Secure File Deletion

```javascript
// server.js — 3-pass overwrite before unlink
for (let i = 0; i < 3; i++) {
  const randomBytes = crypto.randomBytes(fileSize);
  fs.writeSync(fd, randomBytes, 0, fileSize, 0);
  fs.fsyncSync(fd); // Force write to physical disk
}
fs.unlinkSync(filePath);
```

### 6. Replay Attack Prevention

| Vector | Mitigation |
|--------|-----------|
| Reused OTP | `session.used = true` set atomically on first use |
| Expired OTP | Server checks `Date.now() > session.expiresAt` |
| Brute force | Rate limit: 5 OTP attempts / 60s per IP |
| Second print | `session.printCount >= 1` blocks further prints |
| Stolen download URL | Short-lived (10s) single-use download tokens |
| Device switching | Optional device fingerprint binding |

---

## 🧪 Cryptographic Primitives Used

| Purpose | Algorithm | Library |
|---------|-----------|---------|
| Symmetric encryption | AES-256-GCM | Web Crypto API (browser) |
| Key generation | CSPRNG, 256-bit | `crypto.subtle.generateKey` |
| IV generation | CSPRNG, 96-bit | `crypto.getRandomValues` |
| File integrity | SHA-256 | Web Crypto API |
| OTP hashing (server) | PBKDF2-SHA256, 100K rounds | Node.js `crypto` module |
| OTP comparison | Constant-time | `crypto.timingSafeEqual` |
| Session tokens | UUIDv4 | `uuid` package |
| Secure wipe | 3-pass random overwrite | Node.js `fs` + `crypto.randomBytes` |

---

## 🔒 API Reference

### `POST /api/upload`
Upload encrypted file and create session.

**Body (multipart):**
```
encryptedFile: <binary ciphertext>
iv: <hex string, 24 chars>
fileHash: <hex string, 64 chars>
filename: <string>
otp: <6-digit string>
expiresIn: <30-300 seconds>
```

**Response:**
```json
{ "success": true, "sessionId": "...", "expiresAt": 1234567890 }
```

### `POST /api/verify-otp`
Verify OTP and get download token.

**Body:**
```json
{ "sessionId": "...", "otp": "123456", "deviceFingerprint": "..." }
```

**Response:**
```json
{ "valid": true, "iv": "...", "fileHash": "...", "downloadToken": "..." }
```

### `GET /api/file/:token`
Retrieve encrypted file using single-use token (10s TTL).

### `POST /api/print-confirm`
Confirm print and trigger secure file deletion.

**Body:** `{ "sessionId": "..." }`

### `GET /api/session/:id/status`
Get session status (no sensitive data).

### `DELETE /api/session/:id`
Revoke and destroy session + file.

---

## ⚠️ Known Limitations & Future Improvements

### Current Limitations

1. **JavaScript crypto bypass**: A technically skilled user could open DevTools and extract the decryption key from memory. True prevention requires native code or DRM.

2. **Print dialog bypass**: `window.print()` can't prevent a user from printing to PDF (Save as PDF). Consider OS-level print restrictions.

3. **Screen capture**: No defense against screenshots or phone photos. Hardware security (privacy screens) is needed.

4. **In-memory wipe**: JavaScript has no guaranteed way to zero memory. Key material may persist in GC'd objects.

5. **Single server**: No distributed session store. In production, use Redis with TTL.

### Recommended Improvements (Production)

- [ ] Replace in-memory sessions with **Redis** with TTL
- [ ] Add **HTTPS/TLS** (Let's Encrypt)
- [ ] Implement **TOTP** (RFC 6238) instead of random OTP for time-sync validation
- [ ] Add **HSM or KMS** for key wrapping (AWS KMS, HashiCorp Vault)
- [ ] **Electron desktop app** for the cyber café terminal (true process isolation)
- [ ] **WebAuthn** for receiver authentication
- [ ] **MongoDB** with encrypted-at-rest storage
- [ ] **Audit trail** signed with server's private key
- [ ] **Content Security Policy** headers to prevent XSS

---

## 📋 Environment Variables

```env
# .env
PORT=3000
ALLOWED_ORIGIN=http://localhost:3000
NODE_ENV=development
```

---

## 🎓 BTech Presentation Points

1. **E2EE Flow**: Demonstrate that Wireshark shows only ciphertext in transit
2. **Web Crypto API**: Browser-native, FIPS-140 compliant on modern OSes
3. **Zero-Knowledge Server**: Server stores only ciphertext — show the `secure_vault/` directory
4. **OTP Entropy**: `Math.random()` vs `crypto.getRandomValues()` — demonstrate the difference
5. **Timing Attack**: Show `crypto.timingSafeEqual` vs string comparison vulnerability
6. **Secure Delete**: Explain why `fs.unlink()` alone is insufficient on HDDs

---

## 📄 License

MIT License — For educational/demonstration purposes.
