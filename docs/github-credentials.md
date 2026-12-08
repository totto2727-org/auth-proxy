# GitHub Credentials Setup

This guide explains how to create and register the GitHub credentials required by `auth-proxy`:

- `GITHUB_APP_ID` and `GITHUB_APP_PRIVATE_KEY` — used to mint short-lived installation tokens for write operations on allowed owners (`totto2727`, `totto2727-*` by default).
- `GITHUB_READ_ALL_TOKEN` — used as a read-only fallback token for pure read requests (REST `GET`/`HEAD` and GraphQL queries).

## 1. Create the GitHub App

1. Open GitHub and navigate to **Organization Settings -> Developer settings -> GitHub Apps -> New GitHub App** (for example under `totto2727-org`, or your personal account settings).
2. Configure the basic fields:
   - **GitHub App name**: e.g. `totto2727-auth-proxy`
   - **Homepage URL**: `https://github.com/totto2727-org/auth-proxy`
   - **Webhook**: Uncheck **Active** (`auth-proxy` does not receive GitHub webhooks).
   - **Where can this GitHub App be installed?**: Select **Any account**. This allows the same GitHub App to be installed across multiple organizations and personal accounts (such as `totto2727`, `totto2727-org`, and `totto2727-dotfiles`).

## 2. Configure Minimum Repository Permissions

Set only the minimum required **Repository permissions**:

| Permission    | Access level     | Purpose                                                      |
| ------------- | ---------------- | ------------------------------------------------------------ |
| Contents      | `Read and write` | Read repositories, push commits and branches, update files   |
| Pull requests | `Read and write` | Open, update, review, and comment on pull requests           |
| Issues        | `Read and write` | Open, update, label, and comment on issues                   |
| Metadata      | `Read-only`      | Required by GitHub for repository and installation discovery |

Leave all other repository, organization, and account permissions as **No access**.

> **Note on Workflows (`actions/workflows`)**: Granting `Workflows: Read and write` is intentionally deferred for now. Revisit workflow-file update permissions later together with GitHub-side controls (such as repository rulesets, branch protections, and `CODEOWNERS`).

Click **Create GitHub App**.

## 3. Retrieve App ID, Generate Private Key, and Install on Target Accounts

1. **Confirm App ID**: On the App's **General** page, copy the numeric **App ID**. You will register this value as `GITHUB_APP_ID`.
2. **Generate a Private Key (PEM)**: Scroll to **Private keys** and click **Generate a private key**. GitHub downloads a `.pem` file (PKCS#1 `-----BEGIN RSA PRIVATE KEY-----` format). `auth-proxy` accepts both PKCS#1 (`BEGIN RSA PRIVATE KEY`) and PKCS#8 (`BEGIN PRIVATE KEY`) formats directly.
3. **Install the App on target accounts/organizations**:
   - Open **Install App** from the left sidebar.
   - Install the App on each allowed owner account or organization, such as `totto2727`, `totto2727-org`, and `totto2727-dotfiles` (matching `GITHUB_ALLOWED_OWNERS`).
   - **Do not register `installation_id`**: `auth-proxy` dynamically resolves `owner -> installation_id` via `GET /app/installations` and caches the mapping per owner, so no manual `installation_id` configuration is needed.

## 4. Create `GITHUB_READ_ALL_TOKEN` for `totto2727-ai`

1. Sign in to GitHub as `totto2727-ai`.
2. Open **Settings -> Developer settings -> Personal access tokens -> Fine-grained tokens -> Generate new token**.
3. Configure the token:
   - **Token name**: e.g. `auth-proxy-read-all`
   - **Expiration**: Choose an appropriate expiration period and schedule rotation before expiry.
   - **Repository access**: Select **All repositories**.
   - **Repository permissions**: Grant **Read-only** access only (for example `Contents: Read-only`, `Metadata: Read-only`, `Pull requests: Read-only`, `Issues: Read-only`, and `Actions: Read-only` if CI log reads are needed). Do **not** grant any write permissions.
4. Click **Generate token** and copy the generated token value for `GITHUB_READ_ALL_TOKEN`.

## 5. Register Secrets in the GitHub `production` Environment

Register the three secrets in `totto2727-org/auth-proxy` under **Settings -> Environments -> `production` -> Environment secrets**:

- `GITHUB_APP_ID`
- `GITHUB_APP_PRIVATE_KEY`
- `GITHUB_READ_ALL_TOKEN`

### Important: PEM Newline Handling for `GITHUB_APP_PRIVATE_KEY`

`auth-proxy` parses `GITHUB_APP_PRIVATE_KEY` by splitting on actual newline characters (`\n`), **not** literal escaped `\n` sequences.

- **GitHub Web UI**: Paste the full multi-line contents of the downloaded `.pem` file verbatim (including the `-----BEGIN RSA PRIVATE KEY-----` and `-----END RSA PRIVATE KEY-----` lines and real line breaks). Do not collapse it onto a single line with `\n`.
- **GitHub CLI (`gh`)** (recommended to preserve newlines exactly):

```sh
gh secret set GITHUB_APP_ID --repo totto2727-org/auth-proxy --env production
gh secret set GITHUB_APP_PRIVATE_KEY --repo totto2727-org/auth-proxy --env production < path/to/your-app.private-key.pem
gh secret set GITHUB_READ_ALL_TOKEN --repo totto2727-org/auth-proxy --env production
```

After registering all required `production` environment variables and secrets (see [README.md](../README.md#deployment-github-actions--alchemy)), trigger the **Deploy production** workflow (or push to `main`) to deploy `auth-proxy` via Alchemy.
