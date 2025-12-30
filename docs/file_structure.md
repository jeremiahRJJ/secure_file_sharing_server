# Secure File Sharing REST Server — Current Project Structure

```
secure_file_server/
├─ Cargo.toml
├─ .env
├─ data/
│  ├─ app.db
│  └─ uploads/
├─ docs/
│  └─ PROGRESS.md
└─ src/
   ├─ main.rs
   ├─ config.rs
   ├─ state.rs
   ├─ errors.rs
   ├─ auth/
   │  ├─ mod.rs
   │  └─ middleware.rs
   ├─ handlers/
   │  ├─ mod.rs
   │  ├─ health.rs
   │  ├─ auth.rs
   │  └─ me.rs
   └─ db/
      └─ mod.rs
```