import { Context, Effect, Layer, Predicate, Schema } from 'effect'
import type { Redacted } from 'effect'

import type {
  CloudflareBrowserProxyEnv,
  Context7ProxyEnv,
  GitHubProxyEnv,
  LegacyAuthProxyEnv,
  MonidProxyEnv,
  ProjektorProxyEnv,
} from '#alchemy'

import { makeDomainProxyError } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'

type PartialEnv<T> = { [K in keyof T]?: T[K] | undefined }

export type GitHubConfigEnv = PartialEnv<GitHubProxyEnv>
export type CloudflareBrowserConfigEnv = PartialEnv<CloudflareBrowserProxyEnv>
export type Context7ConfigEnv = PartialEnv<Context7ProxyEnv>
export type MonidConfigEnv = PartialEnv<MonidProxyEnv>
export type ProjektorConfigEnv = PartialEnv<ProjektorProxyEnv>
export type LegacyConfigEnv = PartialEnv<Omit<LegacyAuthProxyEnv, 'FATEDB'>>

const NonEmptyTrimmedString = Schema.Trim.pipe(Schema.decodeTo(Schema.NonEmptyString))
const NonEmptySecretSchema = Schema.RedactedFromValue(NonEmptyTrimmedString)

const decodeTrimmedStringEffect = Schema.decodeEffect(NonEmptyTrimmedString)
const decodeSecretEffect = Schema.decodeEffect(NonEmptySecretSchema)

export const decodeNonEmptyString = (
  value: string | undefined,
  label: string,
): Effect.Effect<string, DomainProxyError> =>
  Predicate.isNullish(value)
    ? Effect.fail(makeDomainProxyError.ProxyConfigInvalid({ reason: `Missing or blank ${label}` }))
    : decodeTrimmedStringEffect(value).pipe(
        Effect.mapError(() => makeDomainProxyError.ProxyConfigInvalid({ reason: `Missing or blank ${label}` })),
      )

export const decodeNonEmptySecret = (
  value: string | undefined,
  label: string,
): Effect.Effect<Redacted.Redacted, DomainProxyError> =>
  Predicate.isNullish(value)
    ? Effect.fail(makeDomainProxyError.ProxyConfigInvalid({ reason: `Missing or blank ${label}` }))
    : decodeSecretEffect(value).pipe(
        Effect.mapError(() => makeDomainProxyError.ProxyConfigInvalid({ reason: `Missing or blank ${label}` })),
      )

export interface UpstreamBearerTokenShape {
  token: Effect.Effect<Redacted.Redacted, DomainProxyError>
}

export class UpstreamBearerToken extends Context.Service<UpstreamBearerToken, UpstreamBearerTokenShape>()(
  'auth-proxy/UpstreamBearerToken',
) {}

export const makeUpstreamBearerToken = (rawToken: string | undefined, label: string): UpstreamBearerTokenShape => ({
  token: decodeNonEmptySecret(rawToken, label),
})

export const makeUpstreamBearerTokenLayer = (
  rawToken: string | undefined,
  label: string,
): Layer.Layer<UpstreamBearerToken> => Layer.succeed(UpstreamBearerToken, makeUpstreamBearerToken(rawToken, label))
