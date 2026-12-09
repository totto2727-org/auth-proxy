import { Config, ConfigProvider, Effect, Predicate, Redacted, Schema, String } from 'effect'
import type { Layer } from 'effect'

export const secretNames = [
  'GH_APP_PRIVATE_KEY',
  'GH_READ_ALL_TOKEN',
  'CLOUDFLARE_BROWSER_RUN_TOKEN',
  'CONTEXT7_API_KEY',
  'MONID_API_KEY',
  'PROJEKTOR_API_TOKEN',
  'TURSO_API_TOKEN',
] as const

export type SecretName = (typeof secretNames)[number]

const NonEmptyTrimmedString = Schema.Trim.pipe(Schema.decodeTo(Schema.NonEmptyString))
const NonEmptySecretSchema = Schema.RedactedFromValue(NonEmptyTrimmedString)

export const ghAppIdConfig: Config.Config<string> = Config.schema(NonEmptyTrimmedString, 'GH_APP_ID')

export const secretConfig = (name: SecretName): Config.Config<Redacted.Redacted> =>
  Config.schema(NonEmptySecretSchema, name)

const extractEnvString = (raw: unknown): string | undefined => {
  if (Predicate.isString(raw)) {
    return raw
  }
  if (Redacted.isRedacted(raw)) {
    const inner = Redacted.value(raw)
    return Predicate.isString(inner) ? inner : undefined
  }
  return undefined
}

export const configProviderFromWorkerEnv = (env: object): ConfigProvider.ConfigProvider =>
  ConfigProvider.make((path) => {
    const value = extractEnvString(Reflect.get(env, path.join('_')))
    return Effect.succeed(
      Predicate.isString(value) && !String.isEmpty(value) ? ConfigProvider.makeValue(value) : undefined,
    )
  })

export const configProviderLayerFromWorkerEnv = (env: object): Layer.Layer<never> =>
  ConfigProvider.layer(configProviderFromWorkerEnv(env))
