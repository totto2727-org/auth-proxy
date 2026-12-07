import {
  Clock,
  Context,
  Effect,
  Layer,
  Option,
  Predicate,
  Record,
  Redacted,
  Schema,
  String,
  SynchronizedRef,
} from 'effect'
import { HttpClient, HttpClientRequest, HttpClientResponse } from 'effect/http'

import { secretConfig } from './config.ts'
import { makeDomainProxyError } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'

const tursoTokenExpirationParam = '1h'
const tursoTokenTtlMillis = 3_600_000
const tursoRefreshMarginMillis = 300_000

const TursoTokenResponse = Schema.Struct({
  jwt: Schema.String,
})

const decodeTursoTokenResponse = HttpClientResponse.schemaBodyJson(TursoTokenResponse)

interface CachedTursoToken {
  token: Redacted.Redacted
  expiresAtMillis: number
}

export interface TursoDbTokenProviderShape {
  getDatabaseToken: (org: string, dbName: string) => Effect.Effect<Redacted.Redacted, DomainProxyError>
}

export class TursoDbTokenProvider extends Context.Service<TursoDbTokenProvider, TursoDbTokenProviderShape>()(
  'auth-proxy/TursoDbTokenProvider',
) {}

export interface TursoTokenClientOptions {
  apiBaseUrl?: string | undefined
}

interface RequestTursoTokenInput {
  apiBaseUrl: string
  org: string
  dbName: string
  httpClient: HttpClient.HttpClient
}

const requestTursoDatabaseToken = ({
  apiBaseUrl,
  dbName,
  httpClient,
  org,
}: RequestTursoTokenInput): Effect.Effect<CachedTursoToken, DomainProxyError> =>
  Effect.gen(function* () {
    const apiToken = yield* secretConfig('TURSO_API_TOKEN').pipe(
      Effect.mapError((cause) =>
        makeDomainProxyError.TursoAuthFailure({
          cause,
          message: 'Missing TURSO_API_TOKEN configuration',
        }),
      ),
    )
    const encodedOrg = encodeURIComponent(org)
    const encodedDb = encodeURIComponent(dbName)
    const endpoint = `${apiBaseUrl}/v1/organizations/${encodedOrg}/databases/${encodedDb}/auth/tokens?expiration=${tursoTokenExpirationParam}&authorization=full-access`
    const request = HttpClientRequest.post(endpoint).pipe(
      HttpClientRequest.setHeaders({
        accept: 'application/json',
        authorization: `Bearer ${Redacted.value(apiToken)}`,
      }),
    )
    const decoded = yield* httpClient.execute(request).pipe(
      Effect.flatMap(HttpClientResponse.filterStatusOk),
      Effect.flatMap(decodeTursoTokenResponse),
      Effect.mapError((cause) =>
        makeDomainProxyError.TursoAuthFailure({
          cause,
          message: `Failed to fetch and decode Turso DB token for ${org}/${dbName}`,
        }),
      ),
    )
    const nowMillis = yield* Clock.currentTimeMillis
    return {
      expiresAtMillis: nowMillis + tursoTokenTtlMillis,
      token: Redacted.make(decoded.jwt),
    }
  })

export const TursoDbTokenProviderLive = (
  options?: TursoTokenClientOptions,
): Layer.Layer<TursoDbTokenProvider, never, HttpClient.HttpClient> =>
  Layer.effect(
    TursoDbTokenProvider,
    Effect.gen(function* () {
      const httpClient = yield* HttpClient.HttpClient
      const cacheRef = yield* SynchronizedRef.make<Record<string, CachedTursoToken>>(Record.empty())
      const apiBaseUrl = options?.apiBaseUrl ?? 'https://api.turso.tech'

      const getDatabaseToken = (org: string, dbName: string): Effect.Effect<Redacted.Redacted, DomainProxyError> => {
        const key = `${String.toLowerCase(org)}/${String.toLowerCase(dbName)}`
        return SynchronizedRef.modifyEffect(cacheRef, (currentMap) =>
          Effect.gen(function* () {
            const nowMillis = yield* Clock.currentTimeMillis
            const existing = Record.get(currentMap, key)
            if (Option.isSome(existing) && existing.value.expiresAtMillis - tursoRefreshMarginMillis > nowMillis) {
              return [existing.value.token, currentMap] as const
            }
            const fresh = yield* requestTursoDatabaseToken({ apiBaseUrl, dbName, httpClient, org })
            return [fresh.token, Record.set(currentMap, key, fresh)] as const
          }),
        )
      }

      return { getDatabaseToken }
    }),
  )

export const TursoDbTokenProviderStatic = (token: string | Redacted.Redacted): Layer.Layer<TursoDbTokenProvider> =>
  Layer.succeed(TursoDbTokenProvider, {
    getDatabaseToken: () => Effect.succeed(Predicate.isString(token) ? Redacted.make(token) : token),
  })
