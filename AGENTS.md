# Auth Proxy contributor guidance

This repository implements the zero-secret authentication proxy middleware for Cloudflare Gateway `Forward` on Cloudflare Workers using Effect HTTP and Alchemy.

## Scope and commands

- Use `vp run check`, `vp run test`, `vp run dev`, and `vp run ci` as the single task runner entry points defined in `vite.config.ts` (`vp` is used only for format, lint, test, and task running; Alchemy bundles the Cloudflare Worker directly).
- Keep Worker and Worker Secret (`Config.Redacted` -> `secret_text`) declarations in `alchemy.run.ts`, with `workersDev: { enabled: false, previewsEnabled: false }` on every Worker.
- Keep each Worker's Cloudflare entrypoint (`GatewayMiddleware` `WorkerEntrypoint` and default `fetch`) under `src/workers/` (`github.ts`, `fatedb.ts`, `cloudflare-browser.ts`, `context7.ts`, `monid.ts`, `projektor.ts`, `nix-cache.ts`, `git-sign.ts`) and shared middleware helpers in `src/gateway-middleware.ts`.
- Keep credentials in Cloudflare Worker Secrets and never commit real credentials or Alchemy state files.

## Effect-first and lint policy

- Follow `@totto2727/oxlint/preset/application` (`0.7.x`) across both `src/` and `tests/`.
- Import test APIs from `@effect/vitest` (`it.effect`, `describe`, `expect`).
- Do not buffer request or response bodies except for GitHub GraphQL (`POST /graphql`) query/mutation classification, Nix cache metadata (`PUT /nix-cache-info`, `PUT /<hash>.narinfo`) validation/signing, and Git signing (`POST /sign`, bounded to 1 MiB); stream NAR bodies (`/nar/*`) directly to and from R2.
- Never deploy or modify remote Cloudflare resources without explicit operator approval.
