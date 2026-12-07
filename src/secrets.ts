import { Context, Data, Effect, Layer, Option, Predicate, Redacted, String } from 'effect'

export const secretNames = [
  'GITHUB_APP_ID',
  'GITHUB_APP_PRIVATE_KEY',
  'GITHUB_READ_ALL_TOKEN',
  'CLOUDFLARE_BROWSER_RUN_TOKEN',
  'CONTEXT7_API_KEY',
  'MONID_API_KEY',
  'PROJEKTOR_API_TOKEN',
  'TURSO_API_TOKEN',
  'AGENT_MARKER_TOKEN',
] as const

export type SecretName = (typeof secretNames)[number]

export type SecretError = Data.TaggedEnum<{
  SecretUnavailable: {
    name: SecretName
    reason: string
    cause: unknown
  }
}>

export const makeSecretError = Data.taggedEnum<SecretError>()

export interface SecretStoreShape {
  get: (name: SecretName) => Effect.Effect<Redacted.Redacted, SecretError>
  getOptional: (name: SecretName) => Effect.Effect<Option.Option<Redacted.Redacted>>
}

export class SecretStore extends Context.Service<SecretStore, SecretStoreShape>()('auth-proxy/SecretStore') {}

const nonEmptySecret = (name: SecretName, value: Redacted.Redacted): Effect.Effect<Redacted.Redacted, SecretError> =>
  String.isEmpty(String.trim(Redacted.value(value)))
    ? Effect.fail(makeSecretError.SecretUnavailable({ cause: undefined, name, reason: `Secret ${name} is empty` }))
    : Effect.succeed(value)

const toOptional = (
  effect: Effect.Effect<Redacted.Redacted, SecretError>,
): Effect.Effect<Option.Option<Redacted.Redacted>> =>
  effect.pipe(
    Effect.map((value) => Option.some(value)),
    Effect.catchTag('SecretUnavailable', () => Effect.succeed(Option.none())),
  )

export const SecretStoreFromEnv = (env: Record<string, unknown>): Layer.Layer<SecretStore> => {
  const get = (name: SecretName): Effect.Effect<Redacted.Redacted, SecretError> => {
    const candidate = env[name]
    if (!Predicate.isString(candidate)) {
      return Effect.fail(
        makeSecretError.SecretUnavailable({
          cause: undefined,
          name,
          reason: `Worker secret ${name} is not configured`,
        }),
      )
    }
    return nonEmptySecret(name, Redacted.make(candidate))
  }

  return Layer.succeed(SecretStore, {
    get,
    getOptional: (name) => toOptional(get(name)),
  })
}

export const SecretStoreFromRecord = (
  values: Partial<Record<SecretName, string | Redacted.Redacted>>,
): Layer.Layer<SecretStore> => {
  const get = (name: SecretName): Effect.Effect<Redacted.Redacted, SecretError> => {
    const entry = values[name]
    if (Predicate.isNullish(entry)) {
      return Effect.fail(
        makeSecretError.SecretUnavailable({ cause: undefined, name, reason: `Secret ${name} is not present` }),
      )
    }
    const redacted = Predicate.isString(entry) ? Redacted.make(entry) : entry
    return nonEmptySecret(name, redacted)
  }

  return Layer.succeed(SecretStore, {
    get,
    getOptional: (name) => toOptional(get(name)),
  })
}
