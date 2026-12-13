# GitHub Credentials Setup

This guide explains how to create and register the GitHub credentials that the `auth-proxy-github` Worker needs.

| Name                       | Kind     | Used for                                                                                                                                                                                                                                                             | How to get the value                                                                       |
| -------------------------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| `GH_APP_ID`                | Variable | Signing GitHub App JWTs to mint short-lived installation tokens for writes to allowed owners (`totto2727`, `totto2727-*` by default) and for reads from allowed owners that have the App installed                                                                   | [§3. Get the App ID](#3-get-the-app-id-generate-a-private-key-and-install-the-app)         |
| `GH_APP_PRIVATE_KEY`       | Secret   | Same as `GH_APP_ID` (the PEM key signs the JWT)                                                                                                                                                                                                                      | [§3. Generate a private key](#3-get-the-app-id-generate-a-private-key-and-install-the-app) |
| `GH_PUBLIC_READONLY_TOKEN` | Secret   | Public read-only token for reads that the App cannot serve: external public repositories, owners without an App installation (public only), and requests whose owner is unknown. It also resolves the owner of a public GraphQL node ID before a mutation is allowed | [§4. Create `GH_PUBLIC_READONLY_TOKEN`](#4-create-gh_public_readonly_token)                |

The routing that selects the token is in [`src/github-proxy.ts`](../src/github-proxy.ts). Register all three values as described in [§5](#5-register-the-values-in-the-production-environment).

### Which token each request uses

Private repositories of allowed owners are read with the GitHub App installation token, not with `GH_PUBLIC_READONLY_TOKEN`. `GH_PUBLIC_READONLY_TOKEN` is scoped to public repositories (read-only), so reading private repositories requires installing the GitHub App on the allowed owner. "Installed" means that the App has an installation on the owner, as returned by [`GET /app/installations`](https://docs.github.com/en/rest/apps/apps#list-installations-for-the-authenticated-app).

| Request                                                                                                                                                                             | Allowed owner, App installed | Allowed owner, App not installed | External owner             |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------- | -------------------------------- | -------------------------- |
| Git fetch on `github.com` (`/{owner}/{repo}/info/refs?service=git-upload-pack` and `/{owner}/{repo}/git-upload-pack`)                                                               | App token                    | `GH_PUBLIC_READONLY_TOKEN`       | `GH_PUBLIC_READONLY_TOKEN` |
| REST `GET`/`HEAD` on `/repos/{owner}/{repo}` and `/repos/{owner}/{repo}/*` (`api.github.com` and `uploads.github.com`), and on `/orgs/{org}` and `/orgs/{org}/*` (`api.github.com`) | App token                    | `GH_PUBLIC_READONLY_TOKEN`       | `GH_PUBLIC_READONLY_TOKEN` |
| GraphQL query whose variables name the owner (`owner`, `repositoryOwner`, `organization`, `org`, `login`, or the owner part of `nameWithOwner`, `repositoryNameWithOwner`, `repo`)  | App token                    | `GH_PUBLIC_READONLY_TOKEN`       | `GH_PUBLIC_READONLY_TOKEN` |
| Git push, REST `POST`/`PUT`/`PATCH`/`DELETE` on `/repos/{owner}/{repo}/*` and `/orgs/{org}/*`, and GraphQL mutations                                                                | App token                    | Blocked (`403`)                  | Blocked (`403`)            |

Reads without an owner in the path or in the GraphQL variables always use `GH_PUBLIC_READONLY_TOKEN` (public read-only). Examples are `GET /user`, `GET /search/*`, other `GET` requests on `github.com`, and GraphQL queries that use only a node ID. `auth-proxy` does not retry a read with the other token when GitHub returns `403` or `404`.

> **External owners stay on `GH_PUBLIC_READONLY_TOKEN`**: An installation token accesses resources owned by the account where the App is installed ([Authenticating as a GitHub App installation](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation#about-authentication-as-a-github-app-installation)). GitHub documents implicit read access to public resources only for user access tokens ([Choosing permissions for a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app#about-github-app-permissions)), so `auth-proxy` does not use an installation token for repositories of other owners.

## 1. Create the GitHub App

Official guide: [Registering a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app).

1. Open the **New GitHub App** page of the account that will own the App:
   - Organization (for example `totto2727-org`): [github.com/organizations/totto2727-org/settings/apps/new](https://github.com/organizations/totto2727-org/settings/apps/new)
   - Personal account: [github.com/settings/apps/new](https://github.com/settings/apps/new)
2. Set the basic fields:

   | Field                                       | Value                                         | Reason                                                                                                                                                                                                                                                                                                                                             |
   | ------------------------------------------- | --------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
   | **GitHub App name**                         | For example `totto2727-auth-proxy`            | The name must be unique across GitHub.                                                                                                                                                                                                                                                                                                             |
   | **Homepage URL**                            | `https://github.com/totto2727-org/auth-proxy` | GitHub accepts a public repository URL when the App has no dedicated website.                                                                                                                                                                                                                                                                      |
   | **Webhook** → **Active**                    | Cleared                                       | `auth-proxy` does not receive GitHub webhooks.                                                                                                                                                                                                                                                                                                     |
   | **Where can this GitHub App be installed?** | **Any account**                               | One App can then be installed on several accounts (`totto2727`, `totto2727-org`, `totto2727-dotfiles`, and so on). This makes the App public, so any GitHub user can install it. See [Making a GitHub App public or private](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/making-a-github-app-public-or-private). |

3. Set the permissions in [§2](#2-configure-github-app-permissions), then click **Create GitHub App**.

## 2. Configure GitHub App permissions

Grant only these **Repository permissions**. Reads from allowed owners use the same installation token, so the App needs read access to everything that agents read there. Each permission name links to the list of endpoints that it allows in [Permissions required for GitHub Apps](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps).

| Permission                                                                                                                                        | Access level     | `auth-proxy` path that uses it                                                                                                                                                                             |
| ------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Contents](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#repository-permissions-for-contents)               | `Read and write` | Git clone, fetch, and push over HTTPS on `github.com`, REST reads and writes of contents, commits, branches, and releases (including release asset uploads on `uploads.github.com`), and GraphQL mutations |
| [Pull requests](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#repository-permissions-for-pull-requests)     | `Read and write` | REST reads and writes under `/repos/{owner}/{repo}/pulls`, and GraphQL queries and mutations on pull requests                                                                                              |
| [Issues](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#repository-permissions-for-issues)                   | `Read and write` | REST reads and writes under `/repos/{owner}/{repo}/issues`, and GraphQL queries and mutations on issues                                                                                                    |
| [Metadata](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#repository-permissions-for-metadata)               | `Read-only`      | Basic repository information (for example `GET /repos/{owner}/{repo}`). Read-only is the only access level for this permission.                                                                            |
| [Actions](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#repository-permissions-for-actions)                 | `Read-only`      | REST reads of workflow runs, jobs, logs, and artifacts                                                                                                                                                     |
| [Checks](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#repository-permissions-for-checks)                   | `Read-only`      | REST reads of check runs and check suites                                                                                                                                                                  |
| [Commit statuses](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#repository-permissions-for-commit-statuses) | `Read-only`      | REST reads of commit statuses (for example `GET /repos/{owner}/{repo}/commits/{ref}/status`)                                                                                                               |

All of these paths use the installation token of the target owner. They are implemented in [`src/github-proxy.ts`](../src/github-proxy.ts) (`forwardGitReceivePack`, `forwardRestWriteForOwner`, and `authorizeGraphQL` for writes, and `selectReadTokenForOwner` for reads). GraphQL queries and mutations are classified in [`src/graphql.ts`](../src/graphql.ts).

If agents need optional read permissions for allowed owners—such as Discussions, Deployments, Environments, or the organization permissions Members and Projects—grant them to the App as `Read-only` too. When you add permissions to an existing App, the owner of each installation must approve them before the installation token gets them ([Modifying a GitHub App registration](https://docs.github.com/en/apps/maintaining-github-apps/modifying-a-github-app-registration#changing-the-permissions-of-a-github-app)).

Leave all other repository, organization, and account permissions as **No access**.

> **Note on Workflows**: Do not grant [Workflows](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#repository-permissions-for-workflows) (`Read and write`) for now. This permission lets the App change files in `.github/workflows`. Decide on workflow-file updates later, together with GitHub-side controls such as repository rulesets, branch protections, and `CODEOWNERS`.

## 3. Get the App ID, generate a private key, and install the App

| Step                   | Where                                                                        | What to do                                                                                                                                                                                                                                                                                                                                       | Official guide                                                                                                                                                                 |
| ---------------------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Get the App ID         | **Developer settings → GitHub Apps → Edit** (your App) → **General**         | Copy the numeric **App ID**. This is the value of `GH_APP_ID`.                                                                                                                                                                                                                                                                                   | [Registering a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app)                                             |
| Generate a private key | **Developer settings → GitHub Apps → Edit** (your App) → private key section | Create a new private key. GitHub downloads a `.pem` file in PKCS#1 format (`-----BEGIN RSA PRIVATE KEY-----`). This file is the value of `GH_APP_PRIVATE_KEY`. `auth-proxy` also accepts PKCS#8 (`-----BEGIN PRIVATE KEY-----`).                                                                                                                 | [Generating private keys](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/managing-private-keys-for-github-apps#generating-private-keys) |
| Install the App        | **Developer settings → GitHub Apps → Edit** (your App) → **Install App**     | Click **Install** next to each allowed owner, such as `totto2727`, `totto2727-org`, and `totto2727-dotfiles` (these match the allowed owners `totto2727` and `totto2727-*`). Select **All repositories**: reads from an owner with an installation use the App token, so a repository that is not selected is not readable through `auth-proxy`. | [Installing your own GitHub App](https://docs.github.com/en/apps/using-github-apps/installing-your-own-github-app#installing-your-own-github-app)                              |

The **Developer settings → GitHub Apps** page is [github.com/organizations/totto2727-org/settings/apps](https://github.com/organizations/totto2727-org/settings/apps) for an organization-owned App, or [github.com/settings/apps](https://github.com/settings/apps) for a personally owned App.

Private keys do not expire. GitHub keeps only the public part of the key, so store the downloaded file safely until you register it. See [Storing private keys](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/managing-private-keys-for-github-apps#storing-private-keys).

> **Do not register an installation ID.** `auth-proxy` resolves `owner -> installation_id` through [`GET /app/installations`](https://docs.github.com/en/rest/apps/apps#list-installations-for-the-authenticated-app) and caches the result for each owner. See [`src/github-app.ts`](../src/github-app.ts).

## 4. Create `GH_PUBLIC_READONLY_TOKEN`

`auth-proxy` sends this token with read requests that the GitHub App cannot serve: external public repositories, owners without an App installation, and reads whose owner is unknown (see [Which token each request uses](#which-token-each-request-uses)). All private repositories are read with the GitHub App installation token ([§3](#3-get-the-app-id-generate-a-private-key-and-install-the-app)), and all writes use the GitHub App installation token.

Even though this token reads public repositories only, authenticating with a fine-grained personal access token provides three things:

- **Read-only access to all public repositories on GitHub**: Every fine-grained personal access token always includes read-only access to all public repositories on GitHub without granting any repository, organization, or account permissions ([Creating a fine-grained personal access token](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#creating-a-fine-grained-personal-access-token)).
- **5,000 requests/hour REST rate limit**: Authenticated requests use the user's primary rate limit of 5,000 requests per hour instead of the unauthenticated limit of 60 requests per hour per IP ([Rate limits for the REST API](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api#primary-rate-limit-for-authenticated-users)).
- **GraphQL read access**: The GitHub GraphQL API requires authentication even for public data and provides 5,000 points per hour for user tokens ([Forming calls with GraphQL](https://docs.github.com/en/graphql/guides/forming-calls-with-graphql#authenticating-with-graphql), [Rate limits and query limits for the GraphQL API](https://docs.github.com/en/graphql/overview/rate-limits-and-query-limits-for-the-graphql-api#primary-rate-limit)).

### Token type

| Type                                                                                                                                                                                          | Decision   | Reason                                                                                                                                                                                                                                                                                                                                   |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Fine-grained personal access token](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#fine-grained-personal-access-tokens) | **Use**    | Selecting **Public repositories** with all permissions set to **No access** creates a strictly read-only token for public repositories, with no access to private repositories and no write permissions.                                                                                                                                 |
| [Personal access token (classic)](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#personal-access-tokens-classic)         | Do not use | Even the `public_repo` scope grants read and write access to code, commit statuses, repository projects, collaborators, and deployment statuses on public repositories ([Scopes for OAuth apps](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps#available-scopes)), so it cannot be made read-only. |

### Settings

Sign in to GitHub as `totto2727-ai` and open [github.com/settings/personal-access-tokens/new](https://github.com/settings/personal-access-tokens/new) (**Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token**). Official guide: [Creating a fine-grained personal access token](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#creating-a-fine-grained-personal-access-token).

You can also open the form with the token name pre-filled (see [Pre-filling fine-grained personal access token details using URL parameters](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#pre-filling-fine-grained-personal-access-token-details-using-url-parameters)). When `target_name` and permission parameters are omitted, the form defaults to the signed-in account (`totto2727-ai`), **Public repositories**, and **No access** for all permissions:

```text
https://github.com/settings/personal-access-tokens/new?name=auth-proxy-public-readonly
```

Check every field on the form before you generate the token:

| Setting                                                 | Value                                    | Note                                                                                                                                                                                                              |
| ------------------------------------------------------- | ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Account                                                 | `totto2727-ai`                           | Do not create this token with the owner's own account.                                                                                                                                                            |
| **Token name**                                          | For example `auth-proxy-public-readonly` |                                                                                                                                                                                                                   |
| **Resource owner**                                      | `totto2727-ai` (default)                 | Do not select an organization. Because no organization is targeted, no organization approval is required.                                                                                                         |
| **Expiration**                                          | Set an expiration date                   | Create a new token before the old one expires and replace the `GH_PUBLIC_READONLY_TOKEN` secret in the `production` environment.                                                                                  |
| **Repository access**                                   | **Public repositories**                  | Read-only access to all public repositories on GitHub. Do not select **All repositories** or **Only select repositories**.                                                                                        |
| **Permissions** (Repository, Organization, and Account) | **No access** for all                    | With **Resource owner** set to `totto2727-ai` and **Repository access** set to **Public repositories**, repository and organization permissions do not apply. Leave all **Account permissions** as **No access**. |

Click **Generate token** and copy the token value. This is the value of `GH_PUBLIC_READONLY_TOKEN`.

> **Private repositories**: `GH_PUBLIC_READONLY_TOKEN` cannot read private repositories. To read private repositories of `totto2727` or `totto2727-*` organizations, install the GitHub App on those owners with **All repositories** ([§3](#3-get-the-app-id-generate-a-private-key-and-install-the-app)).

## 5. Register the values in the `production` environment

Open the `production` environment of `totto2727-org/auth-proxy`: [github.com/totto2727-org/auth-proxy/settings/environments](https://github.com/totto2727-org/auth-proxy/settings/environments) → **production**. Official guides: [Managing environments for deployment](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments) and [Creating secrets for an environment](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets#creating-secrets-for-an-environment).

| Name                       | Kind                 | Value                                                                                                    |
| -------------------------- | -------------------- | -------------------------------------------------------------------------------------------------------- |
| `GH_APP_ID`                | Environment variable | App ID from [§3](#3-get-the-app-id-generate-a-private-key-and-install-the-app)                           |
| `GH_APP_PRIVATE_KEY`       | Environment secret   | Full contents of the `.pem` file from [§3](#3-get-the-app-id-generate-a-private-key-and-install-the-app) |
| `GH_PUBLIC_READONLY_TOKEN` | Environment secret   | Public read-only fine-grained token from [§4](#4-create-gh_public_readonly_token)                        |

> **Naming**: GitHub does not allow [secret](https://docs.github.com/en/actions/reference/security/secrets#naming-your-secrets) or [variable](https://docs.github.com/en/actions/reference/workflows-and-actions/variables#naming-conventions-for-configuration-variables) names that start with `GITHUB_`, so `auth-proxy` uses the `GH_` prefix. `GH_APP_ID` is not secret, so register it as a Variable, not a Secret.

### PEM newline handling for `GH_APP_PRIVATE_KEY`

`auth-proxy` splits `GH_APP_PRIVATE_KEY` on real newline characters, **not** on literal `\n` sequences.

- **GitHub web UI**: Paste the full contents of the `.pem` file as they are, including the `-----BEGIN RSA PRIVATE KEY-----` and `-----END RSA PRIVATE KEY-----` lines and the real line breaks. Do not put the key on one line with `\n`.
- **GitHub CLI** ([`gh variable set`](https://cli.github.com/manual/gh_variable_set) and [`gh secret set`](https://cli.github.com/manual/gh_secret_set)) keeps the newlines exactly and is recommended:

```sh
gh variable set GH_APP_ID --repo totto2727-org/auth-proxy --env production
gh secret set GH_APP_PRIVATE_KEY --repo totto2727-org/auth-proxy --env production < path/to/your-app.private-key.pem
gh secret set GH_PUBLIC_READONLY_TOKEN --repo totto2727-org/auth-proxy --env production
```

The other `production` variables and secrets (Cloudflare and API tokens) are listed in [README.md](../README.md#deployment-github-actions--alchemy). After you register all of them, run the **Deploy production** workflow (or push to `main`) to deploy `auth-proxy` with Alchemy.
