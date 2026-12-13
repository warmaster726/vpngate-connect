---
name: web-worker-dev
description: >-
  Build, test, and deploy the isolated Cloudflare Worker web profile portal in
  web/. Use when modifying web/src/*.rs, web/assets/*, or web/wrangler.toml.
---

# Cloudflare Worker Development (`web/`)

The `web/` directory is an isolated `workers-rs` (`wasm32-unknown-unknown`) project excluded from the root Cargo workspace.

## Prerequisites
- Rust target: `rustup target add wasm32-unknown-unknown`
- Build tool: `cargo install --locked worker-build@^0.8`
- Wrangler CLI: available via `npx wrangler` inside `web/`

## Commands (run inside `web/`)
- **Unit tests (native host target)**:
  ```powershell
  cargo test --locked
  ```
- **Build WASM Worker bundle**:
  ```powershell
  worker-build --release
  ```
- **Local dev server**:
  ```powershell
  npx wrangler dev
  ```
- **Deploy** (production deploys are normally handled by `.github/workflows/validate.yml` on `main`):
  ```powershell
  npx wrangler deploy
  ```
