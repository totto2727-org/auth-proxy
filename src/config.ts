import { Config, ConfigProvider, Schema } from 'effect'
import type { Layer, Redacted } from 'effect'

import type { ApiTokenProxyEnv, GitHubProxyEnv, LegacyAuthProxyEnv } from '#alchemy'

export const githubSecretNames = ['GH_APP_PRIVATE_KEY', 'GH_PUBLIC_READONLY_TOKEN'] as const
export type GitHubSecretName = (typeof githubSecretNames)[number]

export const apiTokenSecretNames = [
  'CLOUDFLARE_BROWSER_RUN_TOKEN',
  'CONTEXT7_API_KEY',
  'MONID_API_KEY',
  'PROJEKTOR_API_TOKEN',
] as const
export type ApiTokenSecretName = (typeof apiTokenSecretNames)[number]

export type SecretName = GitHubSecretName | ApiTokenSecretName

export type GitHubConfigEnv = Partial<GitHubProxyEnv>
export type ApiTokenConfigEnv = Partial<ApiTokenProxyEnv>
export type LegacyConfigEnv = Partial<Omit<LegacyAuthProxyEnv, 'FATEDB'>>

export const NonEmptyTrimmedString = Schema.Trim.pipe(Schema.decodeTo(Schema.NonEmptyString))
const NonEmptySecretSchema = Schema.RedactedFromValue(NonEmptyTrimmedString)

export const secretConfig = (name: SecretName): Config.Config<Redacted.Redacted> =>
  Config.schema(NonEmptySecretSchema, name)

export const configProviderLayerFromGitHubEnv = (env: GitHubConfigEnv): Layer.Layer<never> =>
  ConfigProvider.layer(
    ConfigProvider.fromEnvRecord({
      GH_APP_ID: env.GH_APP_ID,
      GH_APP_PRIVATE_KEY: env.GH_APP_PRIVATE_KEY,
      GH_PUBLIC_READONLY_TOKEN: env.GH_PUBLIC_READONLY_TOKEN,
    }),
  )

export const configProviderLayerFromApiTokenEnv = (env: ApiTokenConfigEnv): Layer.Layer<never> =>
  ConfigProvider.layer(
    ConfigProvider.fromEnvRecord({
      CLOUDFLARE_BROWSER_RUN_TOKEN: env.CLOUDFLARE_BROWSER_RUN_TOKEN,
      CONTEXT7_API_KEY: env.CONTEXT7_API_KEY,
      MONID_API_KEY: env.MONID_API_KEY,
      PROJEKTOR_API_TOKEN: env.PROJEKTOR_API_TOKEN,
    }),
  )

export const configProviderLayerFromLegacyEnv = (env: LegacyConfigEnv): Layer.Layer<never> =>
  ConfigProvider.layer(
    ConfigProvider.fromEnvRecord({
      CLOUDFLARE_BROWSER_RUN_TOKEN: env.CLOUDFLARE_BROWSER_RUN_TOKEN,
      CONTEXT7_API_KEY: env.CONTEXT7_API_KEY,
      GH_APP_ID: env.GH_APP_ID,
      GH_APP_PRIVATE_KEY: env.GH_APP_PRIVATE_KEY,
      GH_PUBLIC_READONLY_TOKEN: env.GH_PUBLIC_READONLY_TOKEN,
      MONID_API_KEY: env.MONID_API_KEY,
      PROJEKTOR_API_TOKEN: env.PROJEKTOR_API_TOKEN,
    }),
  )
