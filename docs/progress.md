# Progress Log — Secure File Server (Rust + Axum + SQLite)

## Status
- Current state: Working end-to-end locally + via ngrok demo
- Latest demo: UI "Run Demo Tests" passes (health/register/login/me/upload/private/public/refresh/logout_all)

---

## Completed Chunks

### Chunk 1 — Project bootstrap + health endpoint ✅
- Axum server boots and listens on `BIND_ADDR`
- `GET /health` returns `{ "status": "ok" }`
- Config loaded via env with sensible defaults
- Folders created (data/uploads)

### Chunk 2 — Register ✅
- `POST /register` creates new users
- Validations:
  - username length (3..32)
  - duplicate username rejected (409)
- Passwords stored securely (Argon2 hash)

### Chunk 3 — Login (JWT + refresh token) ✅
- `POST /login` returns:
  - `access_token` (JWT)
  - `refresh_token` (UUID string)
- Wrong credentials rejected
- Refresh tokens stored hashed (SHA-256 of token string)

### Chunk 4 — Auth middleware + protected routes ✅
- `Authorization: Bearer <JWT>` required for protected endpoints
- `GET /me` returns current user (id + username)
- Missing/invalid auth rejected

### Chunk 5 — File upload (multipart) ✅
- `POST /file/upload` (protected)
- Upload stored in `data/uploads/<file_id>`
- DB stores metadata: id, owner, original_name, mime, size, timestamps
- Upload without token rejected

### Chunk 6 — Private download access control ✅
- `GET /file/:id` (protected)
- Owner can download
- Other users get NotFound (404) to avoid leaking existence

### Chunk 7 — Share / revoke share ✅
- `POST /file/:id/share` (owner only)
- `DELETE /file/:id/share/:username` (owner only)
- Shared user can download, revoked user cannot

### Chunk 8 — Public toggle ✅
- `POST /file/:id/public` (owner only) -> makes file public
- `DELETE /file/:id/public` (owner only) -> makes file private again
- `GET /file/public/:id` works without auth only when public

### Chunk 9 — Refresh token rotation ✅
- `POST /token/refresh`:
  - validates refresh token
  - rejects revoked/expired
  - rotates: old refresh becomes invalid
  - returns new access + refresh

### Chunk 10 — Logout + logout_all ✅
- `POST /logout` (body refresh token) -> revokes that refresh
- `POST /logout_all` (protected) -> revokes all refresh tokens for user

### Chunk 11 — Max active sessions ✅
- Max active refresh tokens enforced in:
  - /login
  - /token/refresh
- Oldest active refresh tokens are revoked if limit exceeded

### Chunk 12A — Minimal UI + ngrok demo ✅
- Static UI served from same server origin
- "Run Demo Tests" button performs automated end-to-end checks
- `demo_start.ps1` launches server + ngrok tunnel
- Verified on another device via ngrok URL

---

## Current Completed Features (Checklist)
- [x] Health
- [x] Register + validation
- [x] Login (JWT)
- [x] Refresh token rotation
- [x] Auth middleware + /me
- [x] Upload file (multipart)
- [x] Download (private access)
- [x] Share file (grant + revoke)
- [x] Public file (toggle + public download)
- [x] Logout + logout_all
- [x] Max active sessions enforcement
- [x] Minimal UI + Demo Tests + ngrok script

---

## Notes / Known Warnings (Non-blocking)
- Some DB structs have unused fields (debug-only warnings)
- REFRESH_TTL constant may be unused depending on config wiring

---
