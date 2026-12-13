import { Config, ConfigProvider, Schema } from 'effect'
import type { Layer, Redacted } from 'effect'

import type {
  CloudflareBrowserProxyEnv,
  Context7ProxyEnv,
  GitHubProxyEnv,
  LegacyAuthProxyEnv,
  MonidProxyEnv,
  ProjektorProxyEnv,
} from '#alchemy'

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
export type CloudflareBrowserConfigEnv = Partial<CloudflareBrowserProxyEnv>
export type Context7ConfigEnv = Partial<Context7ProxyEnv>
export type MonidConfigEnv = Partial<MonidProxyEnv>
export type ProjektorConfigEnv = Partial<ProjektorProxyEnv>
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

export const configProviderLayerFromCloudflareBrowserEnv = (env: CloudflareBrowserConfigEnv): Layer.Layer<never> =>
  ConfigProvider.layer(
    ConfigProvider.fromEnvRecord({
      CLOUDFLARE_BROWSER_RUN_TOKEN: env.CLOUDFLARE_BROWSER_RUN_TOKEN,
    }),
  )

export const configProviderLayerFromContext7Env = (env: Context7ConfigEnv): Layer.Layer<never> =>
  ConfigProvider.layer(
    ConfigProvider.fromEnvRecord({
      CONTEXT7_API_KEY: env.CONTEXT7_API_KEY,
    }),
  )

export const configProviderLayerFromMonidEnv = (env: MonidConfigEnv): Layer.Layer<never> =>
  ConfigProvider.layer(
    ConfigProvider.fromEnvRecord({
      MONID_API_KEY: env.MONID_API_KEY,
    }),
  )

export const configProviderLayerFromProjektorEnv = (env: ProjektorConfigEnv): Layer.Layer<never> =>
  ConfigProvider.layer(
    ConfigProvider.fromEnvRecord({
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
