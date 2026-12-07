# Auth Proxy contributor guidance

This repository implements the zero-secret authentication proxy middleware for Cloudflare Gateway `Forward` on Cloudflare Workers using Effect HTTP and Alchemy.

## Scope and commands

- Use `vp run check`, `vp run test`, `vp run build`, and `vp run ci` as the single task runner entry points defined in `vite.config.ts`.
- Keep Worker and Cloudflare Secrets Store resource declarations in `alchemy.run.ts` and `src/entry.workers.ts`.
- Keep the Cloudflare Gateway `Forward` `GatewayMiddleware` adapter in `src/gateway-middleware.ts`.
- Keep secrets in Cloudflare Secrets Store (`auth-proxy-secrets-store`, Pulumi ESC `cloudflare-auth-proxy-secrets-store/production`) and never commit real credentials or Alchemy state files.

## Effect-first and lint policy

- Follow `@totto2727/oxlint/preset/application` (`0.7.x`) across both `src/` and `tests/`.
- Import test APIs from `@effect/vitest` (`it.effect`, `describe`, `expect`).
- Do not buffer request or response bodies except for GitHub GraphQL (`POST /graphql`) query/mutation classification.
- Never deploy or modify remote Cloudflare resources without explicit operator approval.
