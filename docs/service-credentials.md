# Service API Credentials Setup

This guide explains the required permissions, excluded permissions, and issuance steps for the service secrets bound to the dedicated `auth-proxy-*` Workers (`auth-proxy-cloudflare-browser`, `auth-proxy-context7`, `auth-proxy-monid`, `auth-proxy-projektor`, `auth-proxy-nix-cache`, and `auth-proxy-git-sign`).

| Name                           | Kind   | Target hosts / paths                                                                              | Required permissions / scope                                                                                                        | How to get the value                                                                |
| ------------------------------ | ------ | ------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `CLOUDFLARE_BROWSER_RUN_TOKEN` | Secret | `browser-api.totto2727.dev` (`/client/v4/accounts/*/browser-rendering/*` -> `api.cloudflare.com`) | Account → `Browser Run - Edit` (formerly `Browser Rendering - Edit`), limited to the target account                                 | [§1. Create `CLOUDFLARE_BROWSER_RUN_TOKEN`](#1-create-cloudflare_browser_run_token) |
| `CONTEXT7_API_KEY`             | Secret | `context7.com`, `mcp.context7.com`                                                                | Read-only API key (**Write access** unchecked); scoped to its teamspace and bounded by the creator's role                           | [§2. Create `CONTEXT7_API_KEY`](#2-create-context7_api_key)                         |
| `MONID_API_KEY`                | Secret | `api.monid.ai`                                                                                    | `Runs` (`create`, `get`, `list`, `update`), `Resources` (`read`, `create`, `update`, `delete`), `Wallet` (`read`), `Usage` (`read`) | [§3. Create `MONID_API_KEY`](#3-create-monid_api_key)                               |
| `PROJEKTOR_API_TOKEN`          | Secret | `projektor-api.totto2727.dev`                                                                     | Workspace-scoped token with `["read", "write"]` (or `["read"]` for read-only); bounded by the issuing user's workspace role         | [§4. Create `PROJEKTOR_API_TOKEN`](#4-create-projektor_api_token)                   |
| `NIX_CACHE_SIGNING_KEY`        | Secret | `nix-cache-api.totto2727.dev` (`/nix-cache-info`, `/*.narinfo`, `/nar/*`)                         | Dedicated Nix Ed25519 secret keypair (`<key-name>:<base64-64byte-keypair>`) used only for Worker-side `.narinfo` signing            | [§5. Create `NIX_CACHE_SIGNING_KEY`](#5-create-nix_cache_signing_key)               |
| `GIT_SIGN_PRIVATE_KEY`         | Secret | `git-sign-api.totto2727.dev` (`POST /sign`, `GET /public-key`)                                    | Dedicated unencrypted OpenSSH or PKCS#8 Ed25519 private key registered as a GitHub Signing Key on `totto2727-ai`                    | [§6. Create `GIT_SIGN_PRIVATE_KEY`](#6-create-git_sign_private_key)                 |

The shared Bearer-token injector is in [`src/api-token-proxy.ts`](../src/api-token-proxy.ts), the Nix binary cache Worker lives in [`src/nix-cache-proxy.ts`](../src/nix-cache-proxy.ts) and [`src/workers/nix-cache-runtime.ts`](../src/workers/nix-cache-runtime.ts), the Git signing Worker lives in [`src/git-sign-proxy.ts`](../src/git-sign-proxy.ts) and [`src/workers/git-sign-runtime.ts`](../src/workers/git-sign-runtime.ts), and each service's dedicated route definition lives in [`src/workers/cloudflare-browser-runtime.ts`](../src/workers/cloudflare-browser-runtime.ts), [`src/workers/context7-runtime.ts`](../src/workers/context7-runtime.ts), [`src/workers/monid-runtime.ts`](../src/workers/monid-runtime.ts), and [`src/workers/projektor-runtime.ts`](../src/workers/projektor-runtime.ts). Register all six secrets as described in [§7](#7-register-the-secrets-in-the-production-environment).

## 1. Create `CLOUDFLARE_BROWSER_RUN_TOKEN`

Official guides: [Browser Run Quick Actions (REST API)](https://developers.cloudflare.com/browser-run/quick-actions/#rest-api) and [Create API token](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/).

`auth-proxy-cloudflare-browser` accepts authenticated Gateway requests on `browser-api.totto2727.dev` matching `/client/v4/accounts/:accountId/browser-rendering/*` (`cloudflareBrowserRoutes` in [`src/workers/cloudflare-browser-runtime.ts`](../src/workers/cloudflare-browser-runtime.ts)) and forwards them directly to `https://api.cloudflare.com` with `CLOUDFLARE_BROWSER_RUN_TOKEN`. Using the dedicated `browser-api.totto2727.dev` host keeps `api.cloudflare.com` outside Gateway TLS decryption (Cloudflare Gateway does not decrypt `api.cloudflare.com`, and keeping it uninspected avoids certificate conflicts with `wrangler`, `pulumi`, `alchemy`, and `cf`). Clients only point `baseURL` at `https://browser-api.totto2727.dev/client/v4`. Cloudflare renamed the product from **Browser Rendering** to **Browser Run**, while the REST API path remains `/client/v4/accounts/:accountId/browser-rendering/*`.

### Permissions to grant

| Setting               | Value                                                                        | Reason                                                                                           |
| --------------------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| **Permissions**       | **Account → Browser Run → Edit** (or **Account → Browser Rendering → Edit**) | Required by Cloudflare's Browser Run / Browser Rendering REST API endpoints.                     |
| **Account Resources** | **Include → Specific account** (select the target Cloudflare account)        | Restricts the token to the single account that runs Browser Run instead of all visible accounts. |

### Permissions not to grant

| Setting / permission                                                                                        | Reason                                                                                                               |
| ----------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| Any other Account, Zone, or User permissions (Workers, KV, D1, R2, DNS, Account Settings, API Tokens, etc.) | `auth-proxy` only proxies `/client/v4/accounts/:accountId/browser-rendering/*`; no other Cloudflare APIs are needed. |
| **Account Resources → All accounts**                                                                        | Unnecessarily widens access beyond the target account.                                                               |
| Reusing `CLOUDFLARE_API_TOKEN` (the Alchemy deployment token)                                               | Deployment tokens carry broad Workers and state permissions and must stay separate from runtime API tokens.          |

### Issuance steps

1. Open [dash.cloudflare.com/profile/api-tokens](https://dash.cloudflare.com/profile/api-tokens) (**My Profile → API Tokens**).
2. Click **Create Token**, then choose **Create Custom Token** (**Get started**).
3. Enter a descriptive **Token name** (for example `auth-proxy-browser-run`).
4. Under **Permissions**, add a single row: **Account → Browser Run → Edit** (labeled **Browser Rendering → Edit** on older UI screens). Do not add any other permission rows.
5. Under **Account Resources**, select **Include → Specific account** and choose the target account.
6. Optionally set a **TTL** (expiration date), click **Continue to summary** → **Create Token**, and copy the token value immediately (shown only once).

## 2. Create `CONTEXT7_API_KEY`

Official guides: [Manage API Keys](https://context7.com/docs/howto/api-keys) ([Creating API Keys](https://context7.com/docs/howto/api-keys#creating-api-keys), [Write access](https://context7.com/docs/howto/api-keys#write-access), [Teamspace API key access](https://context7.com/docs/howto/api-keys#teamspace-api-key-access), and [Revoking Keys](https://context7.com/docs/howto/api-keys#revoking-keys)).

Context7 does **not** support per-endpoint or per-resource fine-grained scopes. Instead, each API key:

- Reaches only its own teamspace and inherits the role of the user who created it (subject to the teamspace's **API Key Access** policy: **All members**, **Owners and admins only**, or **OAuth only**).
- Has a single **Write access** toggle chosen at creation time (`Read only` vs. `Write access`). This toggle cannot be changed on an existing key.

### Permissions to grant

| Setting          | Value                                | Reason                                                                                                                                                                                              |
| ---------------- | ------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Write access** | Unchecked (**Read only**)            | Allows fetching documentation via `context7.com` and `mcp.context7.com` and reading teamspace settings/usage, while returning `403` (`write_access_required`) on mutations and personal-data reads. |
| **Teamspace**    | Target personal or teamspace account | Each key is automatically confined to its own teamspace.                                                                                                                                            |

### Permissions not to grant

| Setting          | Reason                                                                                                                                                                                         |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Write access** | Grants permission to modify teamspace members, libraries, rules/policies, spending limits, and Docs7/Ask sites, and to read personal data (members, invitations, visitor/assistant questions). |

### Issuance and revocation steps

1. Open the Context7 dashboard: [context7.com/dashboard](https://context7.com/dashboard) (sign in if prompted).
2. In the **API Keys** card, click **Create API Key…**.
3. Enter a descriptive name (for example `auth-proxy`).
4. Leave **Write access** **unchecked** (**Read only**).
5. Create the key and copy the `ctx7sk-...` value immediately (shown only once).

> **Revocation**: Context7 API keys can only be listed and revoked in the dashboard—not through the REST API or Admin MCP. To revoke a key, click the trash (**Revoke**) icon next to it and confirm **Revoke API Key**. Revocation is permanent and takes effect within a minute.

## 3. Create `MONID_API_KEY`

Official guides: [How Monid works](https://monid.ai/docs/guide/how-it-works), [Create an API key](https://monid.ai/docs/api-reference/api-keys/create-an-api-key), [Scope catalog](https://monid.ai/docs/api-reference/api-keys/list-the-scope-catalog), and [Budget controls](https://monid.ai/docs/api-reference/controls/list-workspace-budget-controls).

`auth-proxy` forwards requests to `api.monid.ai` with `MONID_API_KEY` as a Bearer token (`monidRoutes` in [`src/workers/monid-runtime.ts`](../src/workers/monid-runtime.ts)). Restrict the key's scopes in Monid so agents can run tools, manage workflow resources, and inspect balance/usage without altering billing, spend controls, or account access.

### Permissions to grant

| Category    | Scopes to grant                      | Reason                                                                                     |
| ----------- | ------------------------------------ | ------------------------------------------------------------------------------------------ |
| `Runs`      | `create`, `get`, `list`, `update`    | Start tool runs, poll/fetch results, list past runs, and stop or update active runs.       |
| `Resources` | `read`, `create`, `update`, `delete` | Provision, inspect, update, and clean up provider resources and assets during agent tasks. |
| `Wallet`    | `read`                               | Check the prepaid wallet balance (`GET /v1/wallet/balance`) without modifying settings.    |
| `Usage`     | `read` (recommended)                 | Inspect workspace usage and metered billing records.                                       |

### Permissions not to grant

| Category   | Scopes not to grant                  | Reason                                                                         |
| ---------- | ------------------------------------ | ------------------------------------------------------------------------------ |
| `Wallet`   | `update`                             | Prevents changing wallet configuration or billing settings.                    |
| `Top-ups`  | `create`                             | Prevents creating checkout/top-up sessions to add funds to the prepaid wallet. |
| `Controls` | `read`, `create`, `update`, `delete` | Prevents inspecting or weakening workspace budget controls and run caps.       |
| `API keys` | `read`, `create`, `update`, `revoke` | Prevents listing, creating, modifying, or revoking Monid API keys.             |
| `Tenants`  | `read`, `create`, `update`           | Prevents inspecting or modifying tenant records.                               |
| `Webhooks` | `read`                               | Not required for agent requests through `auth-proxy`.                          |

> **Budget and balance boundary**: Enabling `Resources` (`read`, `create`, `update`, `delete`) allows agents to manage recurring-billing resources as well as one-off runs. Spend limits and balance protection are enforced on the Monid side through **Controls** (spend caps) and the prepaid **Wallet** balance—so `Controls`, `Top-ups`, `Wallet: update`, `API keys`, `Tenants`, and `Webhooks` must remain **Do not grant**.

### Issuance steps

1. Open the Monid API Keys page: [app.monid.ai/access/api-keys](https://app.monid.ai/access/api-keys) (via [app.monid.ai](https://app.monid.ai)).
2. Create a new API key (for example `auth-proxy`).
3. Enable only the scopes listed in **Permissions to grant** above, and leave every scope in **Permissions not to grant** unchecked.
4. Generate the key (`mk...`) and copy it immediately (shown only once).

## 4. Create `PROJEKTOR_API_TOKEN`

Source references in `totto2727-org/projektor`:

- Scopes and capability mapping: [`src/contracts/auth-scopes.ts`](https://github.com/totto2727-org/projektor/blob/main/src/contracts/auth-scopes.ts)
- Token authentication, workspace confinement, and live role ceiling: [`src/core/authorization.ts`](https://github.com/totto2727-org/projektor/blob/main/src/core/authorization.ts)
- Personal access token endpoints: [`src/api/routes/auth.ts`](https://github.com/totto2727-org/projektor/blob/main/src/api/routes/auth.ts)
- Workspace API token endpoints: [`src/api/routes/workspaces.ts`](https://github.com/totto2727-org/projektor/blob/main/src/api/routes/workspaces.ts)

### Token types and issuance rules

Both token types are stored in Projektor's `api_tokens` table and can **only be created or revoked from a signed-in interactive human browser session** (Cloudflare Access JWT via `requireInteractiveHuman`). Requests authenticated with an API token or OAuth grant are rejected with `403`, so `PROJEKTOR_API_TOKEN` cannot be used to mint or revoke tokens even though `auth-proxy` forwards `/*` on `projektor-api.totto2727.dev`.

| Token type                                       | How to issue                                                                                                                                 | Workspace confinement (`tokenWorkspaceId`)                                                                                                                    | Expiry                                         |
| ------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------- |
| **Workspace API Token (`pk_...`)** (recommended) | Projektor web UI (`/settings/tokens`, **Connect Agent**) or `POST /api/workspaces/:slug/tokens` (requires workspace `owner` or `admin` role) | Always pinned to a single workspace (`workspace_id` set). Requests targeting any other workspace return `403 Forbidden`.                                      | Optional `expiresInDays` (`1`–`365` days)      |
| **Personal Access Token (PAT)**                  | `POST /auth/tokens` from a signed-in browser session (any signed-in user)                                                                    | Pinned to `workspaceId` if supplied (caller must be a member), or `null` (user-scoped across all the user's workspaces; pass `X-Workspace-Slug` per request). | Optional `expiresAt` (Unix timestamp, seconds) |

### Scopes (`tokenScopes`) and role ceiling

Projektor API tokens support only three scope values (`ScopeSchema = z.enum(['read', 'write', '*'])`). There are no per-project, per-resource, or per-tool token scopes, and empty or unrecognized scopes fail closed (grant nothing).

| Scope value                                | Allowed operations                                                                                                                                  | Recommendation                                                              |
| ------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| `["read", "write"]` (UI: **Read + Write**) | Safe REST methods (`GET`, `HEAD`, `OPTIONS`), mutating REST methods (`POST`, `PUT`, `PATCH`, `DELETE`), and all MCP tools (`write` implies `read`). | **Use** when agents need to create or update issues, comments, or sessions. |
| `["read"]` (UI: **Read-only**)             | Safe REST methods (`GET`, `HEAD`, `OPTIONS`) and read-only MCP tools (`list_*`, `get_*`, `search_*`, `wiki_tree`).                                  | **Use** instead of `write` if agents only need read access.                 |
| `["*"]`                                    | Full access (equivalent to `read` + `write`).                                                                                                       | Prefer explicit `["read", "write"]` or `["read"]` over `["*"]`.             |

> **Live role ceiling**: On every request (`resolveCoreServiceCtx`), Projektor checks the issuing user's live `workspace_members.role` (`owner`, `admin`, `member`, `viewer`) and project/group grants. A token can never exceed its owner's live role—for example, a `write` token owned by a `viewer` still cannot mutate resources, while a token owned by an `owner` or `admin` inherits that role within its granted `read`/`write` scope (except token management and OAuth consent, which remain browser-session-only).

### What not to grant / avoid

| Setting / choice                               | Reason                                                                                                                             |
| ---------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Unscoped user PAT (`workspaceId` omitted)      | Grants access across every workspace the user belongs to. Prefer a workspace-scoped token unless cross-workspace access is needed. |
| `["write"]` or `["*"]` for read-only workflows | Grants mutating REST methods and write MCP tools unnecessarily; use `["read"]` when read-only access is enough.                    |
| No expiration date without a rotation plan     | Set `expiresInDays` (or `expiresAt`) when feasible, and revoke unused or compromised tokens from a signed-in browser session.      |

### Issuance steps

**Option A: Workspace API Token via the Settings UI (recommended)**

1. Sign in to Projektor in a browser as a workspace `owner` or `admin` and open `/settings/tokens` (**Connect Agent**).
2. Open the token creation form and enter a descriptive **Name** (for example `auth-proxy`).
3. Choose **Scope**: **Read + Write (recommended)** (`["read", "write"]`) for agents that update issues or comments, or **Read-only** (`["read"]`) for read-only access.
4. Optionally enter **Expires in (days)** (`1`–`365`), click **Create token**, and copy the `pk_...` value immediately (shown only once).

**Option B: Personal Access Token via `POST /auth/tokens`**

From a signed-in browser session, send `POST https://projektor-api.totto2727.dev/auth/tokens` with a JSON body such as:

```json
{
  "name": "auth-proxy",
  "workspaceId": "<target-workspace-uuid>",
  "scopes": ["read", "write"]
}
```

Omit `workspaceId` only if the token must access multiple workspaces (in which case callers pass `X-Workspace-Slug`). Revoke tokens via `/settings/tokens`, `DELETE /api/workspaces/:slug/tokens/:tokenId`, or `DELETE /auth/tokens/:id` from a signed-in browser session.

## 5. Create `NIX_CACHE_SIGNING_KEY`

`auth-proxy-nix-cache` signs uploaded `.narinfo` files server-side on `PUT /<32-char-nixbase32>.narinfo` using WebCrypto Ed25519 (`src/nix-cache-signing.ts`) before persisting them to the private `auth-proxy-nix-cache` R2 bucket. Clients never hold the signing key and do not need Basic auth or `netrc` credentials; Cloudflare Gateway + WARP enforces access to `nix-cache-api.totto2727.dev`.

### Generating the secret key and deriving the public key

Generate a fresh Nix Ed25519 signing key pair with the Nix CLI:

```sh
nix key generate-secret --key-name nix-cache-api.totto2727.dev-1 > nix-cache.sec
nix key convert-secret-to-public < nix-cache.sec > nix-cache.pub
```

- Store the contents of `nix-cache.sec` (`nix-cache-api.totto2727.dev-1:<base64-64byte-keypair>`) in the `production` GitHub Environment secret `NIX_CACHE_SIGNING_KEY`, then delete the local `nix-cache.sec` file.
- Add the contents of `nix-cache.pub` (`nix-cache-api.totto2727.dev-1:<base64-32byte-pubkey>`) to `extra-trusted-public-keys` in Nix client configuration.
- Programmatically, `deriveNixPublicKey(secretKey)` in [`src/nix-cache-signing.ts`](../src/nix-cache-signing.ts) derives the identical `<key-name>:<base64-32byte-pubkey>` string from the 64-byte Nix keypair (verified against `nix key convert-secret-to-public` in [`src/nix-cache-proxy.test.ts`](../src/nix-cache-proxy.test.ts)).

## 6. Create `GIT_SIGN_PRIVATE_KEY`

`auth-proxy-git-sign` signs validated Git commit and annotated tag payloads with OpenSSH `SSHSIG` v1 (SHA-512 + Ed25519) behind Cloudflare Gateway + WARP on `git-sign-api.totto2727.dev`. It rejects non-`git` `X-Git-Sign-Namespace` headers (`400`), payloads larger than `1 MiB` (`413`), commits that already contain a `gpgsig` header (`400`), non-Git payloads (`400`), and committer/tagger emails outside `GIT_SIGN_ALLOWED_EMAILS` (`403`, defaulting to `2000.0727.hayato+ai@gmail.com`).

### Generating the Ed25519 key pair

Generate a dedicated unencrypted Ed25519 key pair with `ssh-keygen`:

```sh
ssh-keygen -t ed25519 -N "" -C "auth-proxy-git-sign" -f git-sign-ed25519
```

- Upload the contents of `git-sign-ed25519` to the `production` GitHub Environment secret `GIT_SIGN_PRIVATE_KEY` (unencrypted OpenSSH and PKCS#8 Ed25519 PEM formats are both accepted), then delete the local `git-sign-ed25519` private key file.
- Register the contents of `git-sign-ed25519.pub` on the `totto2727-ai` GitHub account under **Settings → SSH and GPG keys → New SSH key** with **Key type** set to **Signing Key** (do not register it as an Authentication Key).
- `GET https://git-sign-api.totto2727.dev/public-key` (behind Gateway + WARP) returns the identical OpenSSH public key line (`ssh-ed25519 <base64> auth-proxy-git-sign`).
- Optionally set `GIT_SIGN_ALLOWED_EMAILS` as a comma-separated `production` environment variable to override the default `2000.0727.hayato+ai@gmail.com`.

## 7. Register the secrets in the `production` environment

Open the `production` environment of `totto2727-org/auth-proxy`: [github.com/totto2727-org/auth-proxy/settings/environments](https://github.com/totto2727-org/auth-proxy/settings/environments) → **production**. Official guides: [Managing environments for deployment](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments) and [Creating secrets for an environment](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets#creating-secrets-for-an-environment).

| Name                           | Kind               | Value                                                                          |
| ------------------------------ | ------------------ | ------------------------------------------------------------------------------ |
| `CLOUDFLARE_BROWSER_RUN_TOKEN` | Environment secret | Custom Cloudflare API token from [§1](#1-create-cloudflare_browser_run_token)  |
| `CONTEXT7_API_KEY`             | Environment secret | Read-only Context7 API key from [§2](#2-create-context7_api_key)               |
| `MONID_API_KEY`                | Environment secret | Scoped Monid API key from [§3](#3-create-monid_api_key)                        |
| `PROJEKTOR_API_TOKEN`          | Environment secret | Projektor workspace API token or PAT from [§4](#4-create-projektor_api_token)  |
| `NIX_CACHE_SIGNING_KEY`        | Environment secret | Nix Ed25519 binary cache secret key from [§5](#5-create-nix_cache_signing_key) |
| `GIT_SIGN_PRIVATE_KEY`         | Environment secret | Ed25519 private key from [§6](#6-create-git_sign_private_key)                  |

You can register all six secrets with the GitHub CLI ([`gh secret set`](https://cli.github.com/manual/gh_secret_set)):

```sh
gh secret set CLOUDFLARE_BROWSER_RUN_TOKEN --repo totto2727-org/auth-proxy --env production
gh secret set CONTEXT7_API_KEY --repo totto2727-org/auth-proxy --env production
gh secret set MONID_API_KEY --repo totto2727-org/auth-proxy --env production
gh secret set PROJEKTOR_API_TOKEN --repo totto2727-org/auth-proxy --env production
gh secret set NIX_CACHE_SIGNING_KEY --repo totto2727-org/auth-proxy --env production
gh secret set GIT_SIGN_PRIVATE_KEY --repo totto2727-org/auth-proxy --env production < git-sign-ed25519
```

The GitHub credentials (`GH_*`) are documented in [docs/github-credentials.md](github-credentials.md), and the full `production` environment variable and secret list is in [README.md](../README.md#deployment-github-actions--alchemy). After you register all of them, run the **Deploy production** workflow (or push to `main`) to deploy `auth-proxy` with Alchemy.
