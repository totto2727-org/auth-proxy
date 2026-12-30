# auth-proxy

Zero-secret authentication proxy middleware on Cloudflare Workers, built with Effect HTTP and Alchemy.

## Overview

`auth-proxy` deploys eight single-service, credential-isolated Cloudflare Workers from one Alchemy Stack (`alchemy.run.ts`). Each Worker runs behind Cloudflare Gateway `Forward` (`GatewayMiddleware` on `WorkerEntrypoint`) with both `*.workers.dev` and version preview URLs disabled (`workersDev: { enabled: false, previewsEnabled: false }`) so no public HTTP endpoint is exposed. AI agents send requests without holding raw credentials; each Worker receives only the binding(s) or Worker Secret (`secret_text`, bound via Alchemy `Config.Redacted` and decoded with Effect `Config` + `Schema`) required for its own service, streaming request/response bodies directly to upstream services.

- **`auth-proxy-github`** (`src/workers/github.ts`): Dynamically resolves `owner -> installation_id` via `GET /app/installations`, caches short-lived installation tokens per owner, and restricts issuance to allowed owners (`totto2727`, `totto2727-*`). Writes and reads from allowed owners with an App installation (Git fetch, REST `GET`/`HEAD` on `/repos/{owner}/*` and `/orgs/{org}/*`, and GraphQL queries whose variables name the owner) use the installation token, so private repositories are read through the App. Reads from external public repositories, owners without an installation, or unknown owners use `GH_PUBLIC_READONLY_TOKEN` (a public read-only fine-grained token). See [Which token each request uses](docs/github-credentials.md#which-token-each-request-uses).
- **`auth-proxy-fatedb`** (`src/workers/fatedb.ts`): Holds **zero secrets** and only the `FATEDB` Service Binding (`fatedb` Worker's `InternalProxyEntrypoint`). Verifies Cloudflare Gateway + WARP authentication (`GatewayMiddlewareContext` + `identity()`) and passes requests for `fatedb-api.totto2727.dev` directly through `FATEDB` with no token injection. Direct Worker HTTP requests are denied with `403 Forbidden`.
- **`auth-proxy-cloudflare-browser`** (`src/workers/cloudflare-browser.ts`): Verifies Cloudflare Gateway + WARP authentication (`GatewayMiddlewareContext` + `identity()`) and forwards `/client/v4/accounts/:accountId/browser-rendering/*` requests from `browser-api.totto2727.dev` directly to `https://api.cloudflare.com` with `CLOUDFLARE_BROWSER_RUN_TOKEN` (without calling `next()`). Using `browser-api.totto2727.dev` keeps `api.cloudflare.com` outside Gateway TLS decryption (where Gateway does not decrypt `api.cloudflare.com` and CLI tools such as `wrangler`/`pulumi`/`alchemy` connect directly).
- **`auth-proxy-context7`** (`src/workers/context7.ts`): Injects `CONTEXT7_API_KEY` for `context7.com` and `mcp.context7.com`.
- **`auth-proxy-monid`** (`src/workers/monid.ts`): Injects `MONID_API_KEY` for `api.monid.ai`.
- **`auth-proxy-projektor`** (`src/workers/projektor.ts`): Injects `PROJEKTOR_API_TOKEN` for `projektor-api.totto2727.dev`.
- **`auth-proxy-nix-cache`** (`src/workers/nix-cache.ts`): Private Nix HTTP Binary Cache (`GET`/`HEAD`/`PUT` on `/nix-cache-info`, `/<32-char-nixbase32>.narinfo`, `/nar/<valid-nar-filename>`) for `nix-cache-api.totto2727.dev`, backed by private R2 bucket `NIX_CACHE_BUCKET` (`auth-proxy-nix-cache`), Cloudflare Cache API, and Worker-side Ed25519 `.narinfo` signing with `NIX_CACHE_SIGNING_KEY` (no Basic auth or `netrc` required; Gateway + WARP enforces access).
- **`auth-proxy-git-sign`** (`src/workers/git-sign.ts`): Signs validated Git commit and annotated tag payloads using OpenSSH `SSHSIG` v1 (SHA-512 + Ed25519) for `git-sign-api.totto2727.dev` (`POST /sign`, `GET /public-key`) with `GIT_SIGN_PRIVATE_KEY` (accepts unencrypted OpenSSH or PKCS#8 Ed25519 keys) and an allowed signer email list `GIT_SIGN_ALLOWED_EMAILS` (defaults to `2000.0727.hayato+ai@gmail.com`). Direct Worker HTTP requests are denied with `403 Forbidden`.

## Workers, target hosts, and bindings

Each Worker is scoped to a single service's credential boundary and rejects requests for any other host with `403 Forbidden` (aside from `GET /_health`):

| Worker                          | Entrypoint                          | Target hosts / paths                                                                              | Worker bindings                                                                 |
| ------------------------------- | ----------------------------------- | ------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| `auth-proxy-github`             | `src/workers/github.ts`             | `github.com`, `api.github.com`, `uploads.github.com`                                              | `GH_APP_ID` (var), `GH_APP_PRIVATE_KEY`, `GH_PUBLIC_READONLY_TOKEN`             |
| `auth-proxy-fatedb`             | `src/workers/fatedb.ts`             | `fatedb-api.totto2727.dev`                                                                        | `FATEDB` (Service Binding -> `fatedb` `InternalProxyEntrypoint`; **0 secrets**) |
| `auth-proxy-cloudflare-browser` | `src/workers/cloudflare-browser.ts` | `browser-api.totto2727.dev` (`/client/v4/accounts/*/browser-rendering/*` -> `api.cloudflare.com`) | `CLOUDFLARE_BROWSER_RUN_TOKEN`                                                  |
| `auth-proxy-context7`           | `src/workers/context7.ts`           | `context7.com`, `mcp.context7.com`                                                                | `CONTEXT7_API_KEY`                                                              |
| `auth-proxy-monid`              | `src/workers/monid.ts`              | `api.monid.ai`                                                                                    | `MONID_API_KEY`                                                                 |
| `auth-proxy-projektor`          | `src/workers/projektor.ts`          | `projektor-api.totto2727.dev`                                                                     | `PROJEKTOR_API_TOKEN`                                                           |
| `auth-proxy-nix-cache`          | `src/workers/nix-cache.ts`          | `nix-cache-api.totto2727.dev` (`/nix-cache-info`, `/*.narinfo`, `/nar/*`)                         | `NIX_CACHE_BUCKET` (private R2), `NIX_CACHE_SIGNING_KEY`                        |
| `auth-proxy-git-sign`           | `src/workers/git-sign.ts`           | `git-sign-api.totto2727.dev` (`POST /sign`, `GET /public-key`)                                    | `GIT_SIGN_PRIVATE_KEY`, `GIT_SIGN_ALLOWED_EMAILS` (optional var)                |

## Deployment (GitHub Actions + Alchemy)

`.github/workflows/deploy.yml` runs `vp run deploy` (`ALCHEMY_STAGE=production alchemy deploy --stage production --yes --no-input`) on pushes to `main` (or via `workflow_dispatch`), using Alchemy's encrypted Cloudflare state store (`Cloudflare.state()`).

Configure the GitHub `production` environment ([`Settings -> Environments -> production`](https://github.com/totto2727-org/auth-proxy/settings/environments)). The GitHub credentials (`GH_*`) are explained in [docs/github-credentials.md](docs/github-credentials.md), and the service API tokens (`CLOUDFLARE_BROWSER_RUN_TOKEN`, `CONTEXT7_API_KEY`, `MONID_API_KEY`, and `PROJEKTOR_API_TOKEN`) are explained in [docs/service-credentials.md](docs/service-credentials.md), including their required permissions:

| Name                           | Kind       | Bound to Worker                 | Purpose                                                                                                                                                                                                                    |
| ------------------------------ | ---------- | ------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CLOUDFLARE_ACCOUNT_ID`        | `Variable` | Alchemy deploy                  | Target Cloudflare account ID for Alchemy deployment and state store                                                                                                                                                        |
| `GH_APP_ID`                    | `Variable` | `auth-proxy-github`             | GitHub App ID ([how to get it](docs/github-credentials.md#3-get-the-app-id-generate-a-private-key-and-install-the-app))                                                                                                    |
| `CLOUDFLARE_API_TOKEN`         | `Secret`   | Alchemy deploy                  | Cloudflare API token with Workers and Alchemy state permissions                                                                                                                                                            |
| `GH_APP_PRIVATE_KEY`           | `Secret`   | `auth-proxy-github`             | GitHub App private key ([how to get it](docs/github-credentials.md#3-get-the-app-id-generate-a-private-key-and-install-the-app))                                                                                           |
| `GH_PUBLIC_READONLY_TOKEN`     | `Secret`   | `auth-proxy-github`             | Public read-only fine-grained token for reads from external public repositories, owners without an App installation, and unknown owners ([how to create it](docs/github-credentials.md#4-create-gh_public_readonly_token)) |
| `CLOUDFLARE_BROWSER_RUN_TOKEN` | `Secret`   | `auth-proxy-cloudflare-browser` | Scoped Bearer token for Cloudflare Browser Run API ([how to create it](docs/service-credentials.md#1-create-cloudflare_browser_run_token))                                                                                 |
| `CONTEXT7_API_KEY`             | `Secret`   | `auth-proxy-context7`           | Scoped Bearer token for Context7 API / MCP ([how to create it](docs/service-credentials.md#2-create-context7_api_key))                                                                                                     |
| `MONID_API_KEY`                | `Secret`   | `auth-proxy-monid`              | Scoped Bearer token for Monid API (`api.monid.ai`) ([how to create it](docs/service-credentials.md#3-create-monid_api_key))                                                                                                |
| `PROJEKTOR_API_TOKEN`          | `Secret`   | `auth-proxy-projektor`          | Scoped Bearer token for Projektor API ([how to create it](docs/service-credentials.md#4-create-projektor_api_token))                                                                                                       |
| `NIX_CACHE_SIGNING_KEY`        | `Secret`   | `auth-proxy-nix-cache`          | Nix Ed25519 binary cache signing key (`<key-name>:<base64-64byte-keypair>`) for Worker-side `.narinfo` signing ([how to create it](docs/service-credentials.md#5-create-nix_cache_signing_key))                            |
| `GIT_SIGN_PRIVATE_KEY`         | `Secret`   | `auth-proxy-git-sign`           | Unencrypted OpenSSH or PKCS#8 Ed25519 private key for Worker-side Git `SSHSIG` v1 signing ([how to create it](docs/service-credentials.md#6-create-git_sign_private_key))                                                  |
| `GIT_SIGN_ALLOWED_EMAILS`      | `Variable` | `auth-proxy-git-sign`           | Optional comma-separated list of allowed committer/tagger email addresses (defaults to `2000.0727.hayato+ai@gmail.com`)                                                                                                    |

## Verification

```sh
vp install --frozen-lockfile
vp run ci
```
