# Notes for coding agents
- This repo names no real person, address or mailbox: tests use example domains.
- Never log addresses, subjects or text. Mail content is untrusted input.
- The Worker that calls `/mail-in` lives in app_deploy (`workers/mail-in`). Both sides test
  the same signature example (`internal/ingest`, `test/mail-in.test.ts`): change both.
- Go and Postgres: `nix shell nixpkgs#go nixpkgs#postgresql_18`.
- A release is a tag `v*`; then the version and hash in app_deploy `pkgs/mail-mcp`.
- Commit and push only when asked.
