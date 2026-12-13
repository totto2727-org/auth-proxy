# auth-proxy

Zero-secret authentication proxy middleware on Cloudflare Workers, built with Effect HTTP and Alchemy.

## Overview

`auth-proxy` runs behind Cloudflare Gateway `Forward` (`GatewayMiddleware` on `WorkerEntrypoint`) and also exposes a standard Cloudflare Worker `fetch` entrypoint from `src/worker.ts` (bundled directly by Alchemy via `alchemy.run.ts`). AI agents send requests without holding raw credentials; the Worker injects scoped credentials from Cloudflare Worker Secrets (`secret_text`, bound via Alchemy `Config.Redacted` and decoded with Effect `Config` + `Schema`) or forwards authenticated requests over Cloudflare Service Bindings, streaming request/response bodies directly to upstream services.

- **GitHub Proxy**: Dynamically resolves `owner -> installation_id` via `GET /app/installations`, caches short-lived installation tokens per owner, and restricts issuance to allowed owners (`totto2727`, `totto2727-*`). Writes and reads from allowed owners with an App installation (Git fetch, REST `GET`/`HEAD` on `/repos/{owner}/*` and `/orgs/{org}/*`, and GraphQL queries whose variables name the owner) use the installation token, so private repositories are read through the App. Reads from external public repositories, owners without an installation, or unknown owners use `GH_PUBLIC_READONLY_TOKEN` (a public read-only fine-grained token). See [Which token each request uses](docs/github-credentials.md#which-token-each-request-uses).
- **FateDB Proxy (Service Binding)**: Verifies Cloudflare Gateway + WARP authentication (`GatewayMiddlewareContext` + `identity()`) and passes requests for `fatedb-api.totto2727.dev` directly through the `FATEDB` Service Binding (`fatedb` Worker's `InternalProxyEntrypoint`) with no token injection. Direct Worker HTTP requests (`*.workers.dev`) are denied with `403 Forbidden`.
- **Declarative API Token Proxies**: Inject scoped Bearer tokens for Cloudflare Browser Run, Context7, Monid, and Projektor.

## Supported services and Worker bindings

Worker name: `auth-proxy` (`GH_APP_ID` bound as `plain_text`, 6 Worker Secrets bound as `secret_text`, and `FATEDB` bound as a Service Binding to `fatedb` `InternalProxyEntrypoint`).

| Service                | Target hosts / paths                                               | Worker bindings                                                     |
| ---------------------- | ------------------------------------------------------------------ | ------------------------------------------------------------------- |
| GitHub                 | `github.com`, `api.github.com`, `uploads.github.com`               | `GH_APP_ID` (var), `GH_APP_PRIVATE_KEY`, `GH_PUBLIC_READONLY_TOKEN` |
| FateDB                 | `fatedb-api.totto2727.dev`                                         | `FATEDB` (Service Binding -> `fatedb` `InternalProxyEntrypoint`)    |
| Cloudflare Browser Run | `api.cloudflare.com` (`/client/v4/accounts/*/browser-rendering/*`) | `CLOUDFLARE_BROWSER_RUN_TOKEN`                                      |
| Context7               | `context7.com`, `mcp.context7.com`                                 | `CONTEXT7_API_KEY`                                                  |
| Monid                  | `api.monid.ai`                                                     | `MONID_API_KEY`                                                     |
| Projektor              | `projektor-api.totto2727.dev`                                      | `PROJEKTOR_API_TOKEN`                                               |

## Deployment (GitHub Actions + Alchemy)

`.github/workflows/deploy.yml` runs `vp run deploy` (`ALCHEMY_STAGE=production alchemy deploy --stage production --yes --no-input`) on pushes to `main` (or via `workflow_dispatch`), using Alchemy's encrypted Cloudflare state store (`Cloudflare.state()`).

Configure the GitHub `production` environment ([`Settings -> Environments -> production`](https://github.com/totto2727-org/auth-proxy/settings/environments)). The GitHub credentials (`GH_*`) are explained in [docs/github-credentials.md](docs/github-credentials.md), and the service API tokens (`CLOUDFLARE_BROWSER_RUN_TOKEN`, `CONTEXT7_API_KEY`, `MONID_API_KEY`, and `PROJEKTOR_API_TOKEN`) are explained in [docs/service-credentials.md](docs/service-credentials.md), including their required permissions:

| Name                           | Kind       | Purpose                                                                                                                                                                                                                    |
| ------------------------------ | ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CLOUDFLARE_ACCOUNT_ID`        | `Variable` | Target Cloudflare account ID for Alchemy deployment and state store                                                                                                                                                        |
| `GH_APP_ID`                    | `Variable` | GitHub App ID ([how to get it](docs/github-credentials.md#3-get-the-app-id-generate-a-private-key-and-install-the-app))                                                                                                    |
| `CLOUDFLARE_API_TOKEN`         | `Secret`   | Cloudflare API token with Workers and Alchemy state permissions                                                                                                                                                            |
| `GH_APP_PRIVATE_KEY`           | `Secret`   | GitHub App private key ([how to get it](docs/github-credentials.md#3-get-the-app-id-generate-a-private-key-and-install-the-app))                                                                                           |
| `GH_PUBLIC_READONLY_TOKEN`     | `Secret`   | Public read-only fine-grained token for reads from external public repositories, owners without an App installation, and unknown owners ([how to create it](docs/github-credentials.md#4-create-gh_public_readonly_token)) |
| `CLOUDFLARE_BROWSER_RUN_TOKEN` | `Secret`   | Scoped Bearer token for Cloudflare Browser Run API ([how to create it](docs/service-credentials.md#1-create-cloudflare_browser_run_token))                                                                                 |
| `CONTEXT7_API_KEY`             | `Secret`   | Scoped Bearer token for Context7 API / MCP ([how to create it](docs/service-credentials.md#2-create-context7_api_key))                                                                                                     |
| `MONID_API_KEY`                | `Secret`   | Scoped Bearer token for Monid API (`api.monid.ai`) ([how to create it](docs/service-credentials.md#3-create-monid_api_key))                                                                                                |
| `PROJEKTOR_API_TOKEN`          | `Secret`   | Scoped Bearer token for Projektor API ([how to create it](docs/service-credentials.md#4-create-projektor_api_token))                                                                                                       |

## Verification

```sh
vp install --frozen-lockfile
vp run ci
```
