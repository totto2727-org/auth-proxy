# auth-proxy

Zero-secret authentication proxy middleware on Cloudflare Workers, built with Effect HTTP, Alchemy, and Cloudflare Secrets Store.

## Overview

`auth-proxy` runs behind Cloudflare Gateway `Forward` (`GatewayMiddleware` on `WorkerEntrypoint`) and also exposes a standard Alchemy Worker `fetch` entrypoint. AI agents send requests without holding raw credentials; the Worker injects scoped credentials from Cloudflare Secrets Store (`auth-proxy-secrets-store`) and streams request/response bodies directly to upstream services.

- **GitHub Proxy**: Dynamically resolves `owner -> installation_id` via `GET /app/installations`, caches short-lived installation tokens per owner, and restricts issuance to allowed owners (`totto2727`, `totto2727-*`). Pure read operations fall back to `GITHUB_READ_ALL_TOKEN`.
- **Turso Proxy**: Uses `TURSO_API_TOKEN` for `api.turso.tech`, and dynamically issues and caches short-lived database JWTs via `POST /v1/organizations/{org}/databases/{dbName}/auth/tokens` for HTTPS SQL data plane requests (`*.turso.io`).
- **Declarative API Token Proxies**: Inject scoped Bearer tokens for Cloudflare Browser Run, Context7, Monid, and Projektor.

## Supported services and secrets

Secrets Store name: `auth-proxy-secrets-store` (`workers` scope, 8 secrets, provisioned by `infra` Pulumi ESC `cloudflare-auth-proxy-secrets-store/production` and reference-bound via `CLOUDFLARE_SECRETS_STORE_ID`).

| Service                | Target hosts / paths                                              | Secret names                                                       |
| ---------------------- | ----------------------------------------------------------------- | ------------------------------------------------------------------ |
| GitHub                 | `github.com`, `api.github.com`, `uploads.github.com`              | `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_READ_ALL_TOKEN` |
| Cloudflare Browser Run | `api.cloudflare.com` (`/client/v4/accounts/*/browser-rendering*`) | `CLOUDFLARE_BROWSER_RUN_TOKEN`                                     |
| Context7               | `context7.com`, `mcp.context7.com`                                | `CONTEXT7_API_KEY`                                                 |
| Monid                  | `api.monid.ai`                                                    | `MONID_API_KEY`                                                    |
| Projektor              | `projektor-api.totto2727.dev`                                     | `PROJEKTOR_API_TOKEN`                                              |
| Turso                  | `api.turso.tech`, `*.turso.io` (`/v2/pipeline`, `/v3/pipeline`)   | `TURSO_API_TOKEN`                                                  |

## Verification

```sh
vp install --frozen-lockfile
vp run ci
```
