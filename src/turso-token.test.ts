import { describe, expect, it } from '@effect/vitest'
import { Array, ConfigProvider, Duration, Effect, Layer, Match, Option, Redacted, Ref } from 'effect'
import { HttpClient, HttpClientResponse } from 'effect/http'
import { TestClock } from 'effect/testing'

import { httpStatusBadGateway, httpStatusOk } from './http-status.ts'
import { parseTursoDatabaseHost } from './turso-proxy.ts'
import { TursoDbTokenProvider, TursoDbTokenProviderLive } from './turso-token.ts'

const initialCallCount = 0
const callIncrement = 1
const expectedRefreshCalls = 2
const halfHourMinutes = 30
const refreshAdvanceMinutes = 30

describe('turso database host parsing', () => {
  it.effect('parses database name and organization slug including hyphenated names', () =>
    Effect.sync(() => {
      const personal = parseTursoDatabaseHost('my-app-db-totto2727.turso.io')
      const aiGroup = parseTursoDatabaseHost('agent-state-totto2727-ai.turso.io')
      const invalid = parseTursoDatabaseHost('invalid.example.com')

      expect(Option.getOrUndefined(personal)).toStrictEqual({ dbName: 'my-app-db', org: 'totto2727' })
      expect(Option.getOrUndefined(aiGroup)).toStrictEqual({ dbName: 'agent-state', org: 'totto2727-ai' })
      expect(Option.isNone(invalid)).toBe(true)
    }),
  )
})

describe('turso database token provider', () => {
  it.effect('issues short-lived DB JWT from TURSO_API_TOKEN, caches it, and refreshes before expiry', () =>
    Effect.gen(function* () {
      const callCount = yield* Ref.make(initialCallCount)
      const capturedUrls = yield* Ref.make<string[]>([])

      const mockHttpClient = HttpClient.make((request) =>
        Effect.gen(function* () {
          const count = yield* Ref.updateAndGet(callCount, (current) => current + callIncrement)
          yield* Ref.update(capturedUrls, (urls) => Array.append(urls, request.url))
          return HttpClientResponse.fromWeb(
            request,
            Response.json({ jwt: `turso_jwt_${count}` }, { status: httpStatusOk }),
          )
        }),
      )

      const configLayer = ConfigProvider.layer(ConfigProvider.fromEnvRecord({ TURSO_API_TOKEN: 'turso-admin-token' }))
      const httpClientLayer = Layer.succeed(HttpClient.HttpClient, mockHttpClient)
      const providerLayer = TursoDbTokenProviderLive().pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Test harness wires mock HttpClient into TursoDbTokenProviderLive.
        Layer.provide(httpClientLayer),
      )

      const result = yield* Effect.gen(function* () {
        const provider = yield* TursoDbTokenProvider
        const first = yield* provider.getDatabaseToken('totto2727-ai', 'agent-state')
        yield* TestClock.adjust(Duration.minutes(halfHourMinutes))
        const second = yield* provider.getDatabaseToken('totto2727-ai', 'agent-state')
        yield* TestClock.adjust(Duration.minutes(refreshAdvanceMinutes))
        const third = yield* provider.getDatabaseToken('totto2727-ai', 'agent-state')
        return { first, second, third }
      }).pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Test harness executes against TursoDbTokenProviderLive and ConfigProvider.
        Effect.provide(Layer.mergeAll(configLayer, providerLayer)),
      )

      const finalCount = yield* Ref.get(callCount)
      const urls = yield* Ref.get(capturedUrls)

      expect(Redacted.value(result.first)).toBe('turso_jwt_1')
      expect(Redacted.value(result.second)).toBe('turso_jwt_1')
      expect(Redacted.value(result.third)).toBe('turso_jwt_2')
      expect(finalCount).toBe(expectedRefreshCalls)
      expect(urls).toStrictEqual([
        'https://api.turso.tech/v1/organizations/totto2727-ai/databases/agent-state/auth/tokens?expiration=1h&authorization=full-access',
        'https://api.turso.tech/v1/organizations/totto2727-ai/databases/agent-state/auth/tokens?expiration=1h&authorization=full-access',
      ])
    }),
  )

  it.effect('fails with TursoAuthFailure when the Turso token API returns an error status', () =>
    Effect.gen(function* () {
      const failingClient = HttpClient.make((request) =>
        Effect.succeed(
          HttpClientResponse.fromWeb(request, new Response('bad gateway', { status: httpStatusBadGateway })),
        ),
      )
      const configLayer = ConfigProvider.layer(ConfigProvider.fromEnvRecord({ TURSO_API_TOKEN: 'turso-admin-token' }))
      const providerLayer = TursoDbTokenProviderLive().pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Test harness wires failing HttpClient into TursoDbTokenProviderLive.
        Layer.provide(Layer.succeed(HttpClient.HttpClient, failingClient)),
      )

      const isTursoError = yield* Effect.gen(function* () {
        const provider = yield* TursoDbTokenProvider
        return yield* provider.getDatabaseToken('totto2727-ai', 'agent-state').pipe(
          Effect.as(false),
          Effect.catch((error) =>
            Effect.succeed(
              Match.value(error).pipe(
                Match.tag('TursoAuthFailure', () => true),
                Match.orElse(() => false),
              ),
            ),
          ),
        )
      }).pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides ConfigProvider and TursoDbTokenProvider.
        Effect.provide(Layer.mergeAll(configLayer, providerLayer)),
      )

      expect(isTursoError).toBe(true)
    }),
  )
})
