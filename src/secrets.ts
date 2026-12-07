import type { ReadSecretClient } from '@alchemy.run/cloudflare/SecretsStore'
import { RuntimeContext } from 'alchemy/RuntimeContext'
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

export const secretsStoreName = 'auth-proxy-secrets-store' as const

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

export type SecretBindings = Partial<Record<SecretName, ReadSecretClient>>

export const SecretStoreFromBindings = (
  bindings: SecretBindings,
  runtimeContext: Context.Service.Shape<typeof RuntimeContext>,
): Layer.Layer<SecretStore> => {
  const get = (name: SecretName): Effect.Effect<Redacted.Redacted, SecretError> => {
    const client = bindings[name]
    if (Predicate.isNullish(client)) {
      return Effect.fail(
        makeSecretError.SecretUnavailable({
          cause: undefined,
          name,
          reason: `Secrets Store binding ${name} is not bound`,
        }),
      )
    }
    return client.get().pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Adapter boundary binds the per-request Alchemy RuntimeContext to hide it from domain services.
      Effect.provideService(RuntimeContext, runtimeContext),
      Effect.mapError((cause) =>
        makeSecretError.SecretUnavailable({
          cause,
          name,
          reason: `Failed to read secret ${name} from Cloudflare Secrets Store`,
        }),
      ),
      Effect.flatMap((value) => nonEmptySecret(name, value)),
    )
  }

  return Layer.succeed(SecretStore, {
    get,
    getOptional: (name) => toOptional(get(name)),
  })
}

export interface RawSecretsStoreBinding {
  get: () => Promise<string>
}

const getRawBindingGetter = (value: unknown): (() => Promise<string>) | undefined => {
  if (!Predicate.isObject(value)) {
    return undefined
  }
  const getter = (value as Record<string, unknown>)['get']
  if (!Predicate.isFunction(getter)) {
    return undefined
  }
  return async () => {
    const resolved: unknown = await Promise.resolve(getter.call(value))
    return Predicate.isString(resolved) ? resolved : ''
  }
}

export const SecretStoreFromRawEnv = (env: Record<string, unknown>): Layer.Layer<SecretStore> => {
  const get = (name: SecretName): Effect.Effect<Redacted.Redacted, SecretError> => {
    const candidate = env[name]
    if (Predicate.isNullish(candidate)) {
      return Effect.fail(
        makeSecretError.SecretUnavailable({
          cause: undefined,
          name,
          reason: `Secrets Store binding ${name} is not configured`,
        }),
      )
    }
    if (Predicate.isString(candidate)) {
      return nonEmptySecret(name, Redacted.make(candidate))
    }
    const readSecret = getRawBindingGetter(candidate)
    if (Predicate.isNullish(readSecret)) {
      return Effect.fail(
        makeSecretError.SecretUnavailable({
          cause: undefined,
          name,
          reason: `Binding ${name} does not expose .get()`,
        }),
      )
    }
    // Native Cloudflare Secrets Store bindings return a Promise<string> from .get().
    return Effect.tryPromise({
      catch: (cause) =>
        makeSecretError.SecretUnavailable({
          cause,
          name,
          reason: `Failed to read secret ${name} from Cloudflare Secrets Store`,
        }),
      try: async () => {
        const raw = await readSecret()
        return raw
      },
    }).pipe(
      Effect.map((raw) => Redacted.make(raw)),
      Effect.flatMap((value) => nonEmptySecret(name, value)),
    )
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
