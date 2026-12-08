import { describe, expect, layer } from '@effect/vitest'
import { Array, ConfigProvider, Context, DateTime, Duration, Effect, Exit, Layer, Redacted, Ref, String } from 'effect'
import { HttpClient, HttpClientResponse } from 'effect/http'
import { TestClock } from 'effect/testing'
import { exportPKCS8, generateKeyPair, jwtVerify } from 'jose'

import { createGitHubAppJwt, GitHubAppTokenProvider, GitHubAppTokenProviderLive } from './github-app.ts'

const jwtPartsCount = 3
const sampleNowMillis = 1_700_000_000_000
const expectedIssuedAtSeconds = 1_699_999_940
const expectedExpiresAtSeconds = 1_700_000_540
const halfHourMinutes = 30
const oneHourMillis = 3_600_000
const refreshAdvanceMinutes = 56
const initialCallCount = 0
const callIncrement = 1
const expectedRefreshCallCount = 2
const httpStatusOk = 200
const httpStatusCreated = 201

const runPromise = <A>(thunk: () => Promise<A>): Effect.Effect<A> =>
  Effect.promise(async () => {
    const result = await thunk()
    return result
  })

const generateTestRsaKeyPair = async (): Promise<{
  privateKeyPem: string
  publicKey: CryptoKey
}> => {
  const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true })
  const privateKeyPem = await exportPKCS8(privateKey)
  return { privateKeyPem, publicKey }
}

describe('github app jwt', () => {
  layer(Layer.empty)('jwt signing', (it) => {
    it.effect('signs a verifiable RS256 JWT with iss, iat, and exp claims', () =>
      Effect.gen(function* () {
        const { privateKeyPem, publicKey } = yield* runPromise(generateTestRsaKeyPair)
        const jwt = yield* createGitHubAppJwt('123456', privateKeyPem, sampleNowMillis)
        const parts = String.split('.')(jwt)

        const verified = yield* runPromise(async () => {
          const result = await jwtVerify(jwt, publicKey, {
            algorithms: ['RS256'],
            currentDate: DateTime.toDateUtc(DateTime.makeUnsafe(sampleNowMillis)),
          })
          return result
        })

        expect(parts).toHaveLength(jwtPartsCount)
        expect(verified.protectedHeader.alg).toBe('RS256')
        expect(verified.payload.iss).toBe('123456')
        expect(verified.payload.iat).toBe(expectedIssuedAtSeconds)
        expect(verified.payload.exp).toBe(expectedExpiresAtSeconds)
      }),
    )
  })
})

interface GitHubAppMockRecorderShape {
  tokenCalls: Ref.Ref<number>
}

class GitHubAppMockRecorder extends Context.Service<GitHubAppMockRecorder, GitHubAppMockRecorderShape>()(
  'auth-proxy/GitHubAppMockRecorder',
) {}

const githubAppTestLayer = Layer.unwrap(
  Effect.gen(function* () {
    const { privateKeyPem } = yield* runPromise(generateTestRsaKeyPair)
    const tokenCalls = yield* Ref.make(initialCallCount)
    const capturedUrls = yield* Ref.make<string[]>([])

    const mockHttpClient = HttpClient.make((request) =>
      Effect.gen(function* () {
        yield* Ref.update(capturedUrls, (urls) => Array.append(urls, request.url))
        if (String.includes('/app/installations?')(request.url)) {
          const payload = JSON.stringify([
            { account: { login: 'totto2727-org' }, id: 42 },
            { account: { login: 'third-party-org' }, id: 99 },
          ])
          return HttpClientResponse.fromWeb(
            request,
            new Response(payload, { headers: { 'content-type': 'application/json' }, status: httpStatusOk }),
          )
        }
        const count = yield* Ref.updateAndGet(tokenCalls, (current) => current + callIncrement)
        const expiresAtIso = DateTime.formatIso(DateTime.makeUnsafe(oneHourMillis * count))
        const body = JSON.stringify({
          expires_at: expiresAtIso,
          token: `ghs_installation_token_${count}`,
        })
        return HttpClientResponse.fromWeb(
          request,
          new Response(body, { headers: { 'content-type': 'application/json' }, status: httpStatusCreated }),
        )
      }),
    )

    const configLayer = ConfigProvider.layer(
      ConfigProvider.fromEnvRecord({
        GH_APP_ID: '999',
        GH_APP_PRIVATE_KEY: privateKeyPem,
      }),
    )
    return Layer.mergeAll(
      configLayer,
      GitHubAppTokenProviderLive(),
      Layer.succeed(GitHubAppMockRecorder, { tokenCalls }),
    ).pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Test layer wires mock HttpClient into GitHubAppTokenProviderLive.
      Layer.provide(Layer.succeed(HttpClient.HttpClient, mockHttpClient)),
    )
  }),
)

describe('github app dynamic installation lookup and cache', () => {
  layer(githubAppTestLayer)('installation lookup and cache', (it) => {
    it.effect('resolves owner -> installation_id dynamically, caches tokens, and blocks third-party owners', () =>
      Effect.gen(function* () {
        const provider = yield* GitHubAppTokenProvider
        const { tokenCalls } = yield* GitHubAppMockRecorder
        const first = yield* provider.getInstallationTokenForOwner('totto2727-org')
        yield* TestClock.adjust(Duration.minutes(halfHourMinutes))
        const second = yield* provider.getInstallationTokenForOwner('totto2727-org')
        yield* TestClock.adjust(Duration.minutes(refreshAdvanceMinutes))
        const third = yield* provider.getInstallationTokenForOwner('totto2727-org')
        const blocked = yield* Effect.exit(provider.getInstallationTokenForOwner('third-party-org'))

        const finalTokenCalls = yield* Ref.get(tokenCalls)

        expect(Redacted.value(first)).toBe('ghs_installation_token_1')
        expect(Redacted.value(second)).toBe('ghs_installation_token_1')
        expect(Redacted.value(third)).toBe('ghs_installation_token_2')
        expect(Exit.isFailure(blocked)).toBe(true)
        expect(finalTokenCalls).toBe(expectedRefreshCallCount)
      }),
    )
  })
})
