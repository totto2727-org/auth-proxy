import { describe, expect, layer } from '@effect/vitest'
import { Array, ConfigProvider, Context, Duration, Effect, Layer, Match, Option, Redacted, Ref } from 'effect'
import { HttpClient, HttpClientResponse } from 'effect/http'
import { TestClock } from 'effect/testing'

import { httpStatusBadGateway, httpStatusOk } from './http-status.ts'
import { AuthProxyPolicyLive, defaultAuthProxyPolicy } from './policy.ts'
import { parseTursoDatabaseHost } from './turso-proxy.ts'
import { TursoDbTokenProvider, TursoDbTokenProviderLive } from './turso-token.ts'

const initialCallCount = 0
const callIncrement = 1
const expectedRefreshCalls = 2
const halfHourMinutes = 30
const refreshAdvanceMinutes = 30

interface TursoMockRecorderShape {
  callCount: Ref.Ref<number>
  capturedUrls: Ref.Ref<string[]>
}

class TursoMockRecorder extends Context.Service<TursoMockRecorder, TursoMockRecorderShape>()(
  'auth-proxy/TursoMockRecorder',
) {}

const tursoConfigLayer = ConfigProvider.layer(ConfigProvider.fromEnvRecord({ TURSO_API_TOKEN: 'turso-admin-token' }))

const tursoSuccessTestLayer = Layer.unwrap(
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
    const mockHttpClientLayer = Layer.succeed(HttpClient.HttpClient, mockHttpClient)
    const recorderLayer = Layer.succeed(TursoMockRecorder, { callCount, capturedUrls })
    return TursoDbTokenProviderLive.pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Test layer provides mock recorder.
      Layer.provideMerge(recorderLayer),
      // oxlint-disable-next-line rules/no-effect-provide -- Test layer provides mock HttpClient.
      Layer.provideMerge(mockHttpClientLayer),
      // oxlint-disable-next-line rules/no-effect-provide -- Test layer provides AuthProxyPolicyLive.
      Layer.provideMerge(AuthProxyPolicyLive),
      // oxlint-disable-next-line rules/no-effect-provide -- Test layer provides Turso ConfigProvider.
      Layer.provideMerge(tursoConfigLayer),
    )
  }),
)

const failingTursoHttpClient = HttpClient.make((request) =>
  Effect.succeed(HttpClientResponse.fromWeb(request, new Response('bad gateway', { status: httpStatusBadGateway }))),
)

const tursoFailureTestLayer = TursoDbTokenProviderLive.pipe(
  // oxlint-disable-next-line rules/no-effect-provide -- Test layer provides failing HttpClient.
  Layer.provideMerge(Layer.succeed(HttpClient.HttpClient, failingTursoHttpClient)),
  // oxlint-disable-next-line rules/no-effect-provide -- Test layer provides AuthProxyPolicyLive.
  Layer.provideMerge(AuthProxyPolicyLive),
  // oxlint-disable-next-line rules/no-effect-provide -- Test layer provides Turso ConfigProvider.
  Layer.provideMerge(tursoConfigLayer),
)

describe('turso database host parsing', () => {
  layer(Layer.empty)('host parsing', (it) => {
    it.effect('parses database name and organization slug including hyphenated names', () =>
      Effect.sync(() => {
        const personal = parseTursoDatabaseHost(
          'my-app-db-totto2727.turso.io',
          defaultAuthProxyPolicy.tursoOrganizations,
        )
        const aiGroup = parseTursoDatabaseHost(
          'agent-state-totto2727-ai.turso.io',
          defaultAuthProxyPolicy.tursoOrganizations,
        )
        const invalid = parseTursoDatabaseHost('invalid.example.com', defaultAuthProxyPolicy.tursoOrganizations)

        expect(Option.getOrUndefined(personal)).toStrictEqual({ dbName: 'my-app-db', org: 'totto2727' })
        expect(Option.getOrUndefined(aiGroup)).toStrictEqual({ dbName: 'agent-state', org: 'totto2727-ai' })
        expect(Option.isNone(invalid)).toBe(true)
      }),
    )
  })
})

describe('turso database token provider', () => {
  layer(tursoSuccessTestLayer)('caching and refresh', (it) => {
    it.effect('issues short-lived DB JWT from TURSO_API_TOKEN, caches it, and refreshes before expiry', () =>
      Effect.gen(function* () {
        const provider = yield* TursoDbTokenProvider
        const { callCount, capturedUrls } = yield* TursoMockRecorder
        const first = yield* provider.getDatabaseToken('totto2727-ai', 'agent-state')
        yield* TestClock.adjust(Duration.minutes(halfHourMinutes))
        const second = yield* provider.getDatabaseToken('totto2727-ai', 'agent-state')
        yield* TestClock.adjust(Duration.minutes(refreshAdvanceMinutes))
        const third = yield* provider.getDatabaseToken('totto2727-ai', 'agent-state')

        const finalCount = yield* Ref.get(callCount)
        const urls = yield* Ref.get(capturedUrls)

        expect(Redacted.value(first)).toBe('turso_jwt_1')
        expect(Redacted.value(second)).toBe('turso_jwt_1')
        expect(Redacted.value(third)).toBe('turso_jwt_2')
        expect(finalCount).toBe(expectedRefreshCalls)
        expect(urls).toStrictEqual([
          'https://api.turso.tech/v1/organizations/totto2727-ai/databases/agent-state/auth/tokens?expiration=1h&authorization=full-access',
          'https://api.turso.tech/v1/organizations/totto2727-ai/databases/agent-state/auth/tokens?expiration=1h&authorization=full-access',
        ])
      }),
    )
  })

  layer(tursoFailureTestLayer)('error handling', (it) => {
    it.effect('fails with TursoAuthFailure when the Turso token API returns an error status', () =>
      Effect.gen(function* () {
        const provider = yield* TursoDbTokenProvider
        const isTursoError = yield* provider.getDatabaseToken('totto2727-ai', 'agent-state').pipe(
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

        expect(isTursoError).toBe(true)
      }),
    )
  })
})
