# auth-proxy

Zero-secret authentication proxy middleware on Cloudflare Workers, built with Effect HTTP and Alchemy.

## Overview

`auth-proxy` runs behind Cloudflare Gateway `Forward` (`GatewayMiddleware` on `WorkerEntrypoint`) and also exposes a standard Cloudflare Worker `fetch` entrypoint from `src/worker.ts` (bundled directly by Alchemy via `alchemy.run.ts`). AI agents send requests without holding raw credentials; the Worker injects scoped credentials from Cloudflare Worker Secrets (`secret_text`, bound via Alchemy `Config.Redacted` and decoded with Effect `Config` + `Schema`) and streams request/response bodies directly to upstream services.

- **GitHub Proxy**: Dynamically resolves `owner -> installation_id` via `GET /app/installations`, caches short-lived installation tokens per owner, and restricts issuance to allowed owners (`totto2727`, `totto2727-*`). Pure read operations fall back to `GITHUB_READ_ALL_TOKEN`.
- **Turso Proxy**: Uses `TURSO_API_TOKEN` for `api.turso.tech`, and dynamically issues and caches short-lived database JWTs via `POST /v1/organizations/{org}/databases/{dbName}/auth/tokens` for HTTPS SQL data plane requests (`*.turso.io`).
- **Declarative API Token Proxies**: Inject scoped Bearer tokens for Cloudflare Browser Run, Context7, Monid, and Projektor.

## Supported services and Worker Secrets

Worker name: `auth-proxy` (8 Worker Secrets bound as `secret_text`).

| Service                | Target hosts / paths                                              | Worker Secret names                                                |
| ---------------------- | ----------------------------------------------------------------- | ------------------------------------------------------------------ |
| GitHub                 | `github.com`, `api.github.com`, `uploads.github.com`              | `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_READ_ALL_TOKEN` |
| Cloudflare Browser Run | `api.cloudflare.com` (`/client/v4/accounts/*/browser-rendering*`) | `CLOUDFLARE_BROWSER_RUN_TOKEN`                                     |
| Context7               | `context7.com`, `mcp.context7.com`                                | `CONTEXT7_API_KEY`                                                 |
| Monid                  | `api.monid.ai`                                                    | `MONID_API_KEY`                                                    |
| Projektor              | `projektor-api.totto2727.dev`                                     | `PROJEKTOR_API_TOKEN`                                              |
| Turso                  | `api.turso.tech`, `*.turso.io` (`/v2/pipeline`, `/v3/pipeline`)   | `TURSO_API_TOKEN`                                                  |

## Deployment (GitHub Actions + Alchemy)

`.github/workflows/deploy.yml` runs `vp run deploy` (`ALCHEMY_STAGE=production alchemy deploy --stage production --yes --no-input`) on pushes to `main` (or via `workflow_dispatch`), using Alchemy's encrypted Cloudflare state store (`Cloudflare.state()`).

Configure the GitHub `production` environment with:

- **Variables (`vars`)**:
  - `CLOUDFLARE_ACCOUNT_ID` (required)
  - `GITHUB_ALLOWED_OWNERS`, `MONID_HOSTS`, `PROJEKTOR_HOSTS`, `TURSO_ORGANIZATIONS` (optional overrides)
- **Secrets (`secrets`)**:
  - `CLOUDFLARE_API_TOKEN` (Cloudflare Workers + Alchemy state permissions)
  - `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_READ_ALL_TOKEN`, `CLOUDFLARE_BROWSER_RUN_TOKEN`, `CONTEXT7_API_KEY`, `MONID_API_KEY`, `PROJEKTOR_API_TOKEN`, `TURSO_API_TOKEN`

For step-by-step instructions on creating and registering the GitHub App and `GITHUB_READ_ALL_TOKEN`, see [docs/github-credentials.md](docs/github-credentials.md).

## Verification

```sh
vp install --frozen-lockfile
vp run ci
```
