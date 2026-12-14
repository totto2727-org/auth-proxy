import { Context, Layer } from 'effect'
import type { Effect, Redacted } from 'effect'

import { decodeNonEmptySecret, decodeNonEmptyString } from './config.ts'
import type { GitHubConfigEnv } from './config.ts'
import type { DomainProxyError } from './proxy.ts'

export interface GitHubCredentialsShape {
  appId: Effect.Effect<string, DomainProxyError>
  appPrivateKey: Effect.Effect<Redacted.Redacted, DomainProxyError>
  publicReadonlyToken: Effect.Effect<Redacted.Redacted, DomainProxyError>
}

export class GitHubCredentials extends Context.Service<GitHubCredentials, GitHubCredentialsShape>()(
  'auth-proxy/GitHubCredentials',
) {}

export const makeGitHubCredentials = (env: GitHubConfigEnv): GitHubCredentialsShape => ({
  appId: decodeNonEmptyString(env.GH_APP_ID, 'GH_APP_ID'),
  appPrivateKey: decodeNonEmptySecret(env.GH_APP_PRIVATE_KEY, 'GH_APP_PRIVATE_KEY'),
  publicReadonlyToken: decodeNonEmptySecret(env.GH_PUBLIC_READONLY_TOKEN, 'GH_PUBLIC_READONLY_TOKEN'),
})

export const makeGitHubCredentialsLayer = (env: GitHubConfigEnv): Layer.Layer<GitHubCredentials> =>
  Layer.succeed(GitHubCredentials, makeGitHubCredentials(env))
