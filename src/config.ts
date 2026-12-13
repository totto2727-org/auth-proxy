import { Config, ConfigProvider, Schema } from 'effect'
import type { Layer, Redacted } from 'effect'

export const secretNames = [
  'GH_APP_PRIVATE_KEY',
  'GH_PUBLIC_READONLY_TOKEN',
  'CLOUDFLARE_BROWSER_RUN_TOKEN',
  'CONTEXT7_API_KEY',
  'MONID_API_KEY',
  'PROJEKTOR_API_TOKEN',
] as const

export type SecretName = (typeof secretNames)[number]

export type WorkerConfigEnv = Partial<Omit<Cloudflare.Env, 'FATEDB'>>

const NonEmptyTrimmedString = Schema.Trim.pipe(Schema.decodeTo(Schema.NonEmptyString))
const NonEmptySecretSchema = Schema.RedactedFromValue(NonEmptyTrimmedString)

export const ghAppIdConfig: Config.Config<string> = Config.schema(NonEmptyTrimmedString, 'GH_APP_ID')

export const secretConfig = (name: SecretName): Config.Config<Redacted.Redacted> =>
  Config.schema(NonEmptySecretSchema, name)

export const configProviderFromWorkerEnv = (env: WorkerConfigEnv): ConfigProvider.ConfigProvider =>
  ConfigProvider.fromEnvRecord({
    CLOUDFLARE_BROWSER_RUN_TOKEN: env.CLOUDFLARE_BROWSER_RUN_TOKEN,
    CONTEXT7_API_KEY: env.CONTEXT7_API_KEY,
    GH_APP_ID: env.GH_APP_ID,
    GH_APP_PRIVATE_KEY: env.GH_APP_PRIVATE_KEY,
    GH_PUBLIC_READONLY_TOKEN: env.GH_PUBLIC_READONLY_TOKEN,
    MONID_API_KEY: env.MONID_API_KEY,
    PROJEKTOR_API_TOKEN: env.PROJEKTOR_API_TOKEN,
  })

export const configProviderLayerFromWorkerEnv = (env: WorkerConfigEnv): Layer.Layer<never> =>
  ConfigProvider.layer(configProviderFromWorkerEnv(env))
