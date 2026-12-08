import { Array, Config, ConfigProvider, Option, Predicate, Record, Redacted, Result, Schema } from 'effect'
import type { Layer } from 'effect'

export const secretNames = [
  'GH_APP_PRIVATE_KEY',
  'GH_READ_ALL_TOKEN',
  'CLOUDFLARE_BROWSER_RUN_TOKEN',
  'CONTEXT7_API_KEY',
  'MONID_API_KEY',
  'PROJEKTOR_API_TOKEN',
  'TURSO_API_TOKEN',
  'AGENT_MARKER_TOKEN',
] as const

export type SecretName = (typeof secretNames)[number]

const NonEmptyTrimmedString = Schema.Trim.pipe(Schema.decodeTo(Schema.NonEmptyString))
const NonEmptySecretSchema = Schema.RedactedFromValue(NonEmptyTrimmedString)

export const ghAppIdConfig: Config.Config<string> = Config.schema(NonEmptyTrimmedString, 'GH_APP_ID')

export const secretConfig = (name: SecretName): Config.Config<Redacted.Redacted> =>
  Config.schema(NonEmptySecretSchema, name)

export const optionalSecretConfig = (name: SecretName): Config.Config<Option.Option<Redacted.Redacted>> =>
  Config.option(secretConfig(name))

const optionalStringListConfig = (name: string): Config.Config<string[] | undefined> =>
  Config.option(Config.Array(NonEmptyTrimmedString, name)).pipe(
    Config.map((maybeItems) =>
      Option.isSome(maybeItems) && !Array.isReadonlyArrayEmpty(maybeItems.value) ? [...maybeItems.value] : undefined,
    ),
  )

export const runtimeRoutingConfig = Config.all({
  githubAllowedOwners: optionalStringListConfig('GITHUB_ALLOWED_OWNERS'),
  githubAllowedRepos: optionalStringListConfig('GITHUB_ALLOWED_REPOS'),
  monidHosts: optionalStringListConfig('MONID_HOSTS'),
  projektorHosts: optionalStringListConfig('PROJEKTOR_HOSTS'),
  requireMarkerForBrowserTraffic: Config.Boolean('REQUIRE_MARKER_FOR_BROWSER_TRAFFIC').pipe(Config.withDefault(false)),
  tursoOrganizations: optionalStringListConfig('TURSO_ORGANIZATIONS'),
})

export const configProviderFromWorkerEnv = (env: Record<string, unknown>): ConfigProvider.ConfigProvider => {
  const stringEntries = Array.filterMap(Record.toEntries(env), ([key, value]) => {
    if (Predicate.isString(value)) {
      return Result.succeed([key, value] as [string, string])
    }
    if (Redacted.isRedacted(value)) {
      const inner = Redacted.value(value)
      return Predicate.isString(inner) ? Result.succeed([key, inner] as [string, string]) : Result.failVoid
    }
    return Result.failVoid
  })
  return ConfigProvider.fromEnvRecord(Record.fromEntries(stringEntries))
}

export const configProviderLayerFromWorkerEnv = (env: Record<string, unknown>): Layer.Layer<never> =>
  ConfigProvider.layer(configProviderFromWorkerEnv(env))
