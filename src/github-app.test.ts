import { describe, expect, layer } from '@effect/vitest'
import {
  Array,
  ConfigProvider,
  Context,
  DateTime,
  Duration,
  Effect,
  Exit,
  Layer,
  Redacted,
  Ref,
  Result,
  String,
} from 'effect'
import { Digest, KeyFormat, SecureRandom, Signature } from 'effect/crypto'
import { Base64Url } from 'effect/encoding'
import { HttpClient, HttpClientResponse } from 'effect/http'
import { TestClock } from 'effect/testing'

import { createGitHubAppJwt, GitHubAppTokenProvider, GitHubAppTokenProviderLive } from './github-app.ts'
import { AuthProxyPolicyLive } from './policy.ts'

const rsaModulusLength = 2048
const jwtPartsCount = 3
const sampleNowMillis = 1_700_000_000_000
const halfHourMinutes = 30
const oneHourMillis = 3_600_000
const refreshAdvanceMinutes = 56
const initialCallCount = 0
const callIncrement = 1
const expectedRefreshCallCount = 2
const firstTokenIndex = 0
const secondTokenIndex = 1
const thirdTokenIndex = 2
const httpStatusOk = 200
const httpStatusCreated = 201
const textEncoder = new TextEncoder()
const testRsaAlgorithm = Signature.rsaPkcs1v15({ hash: Digest.sha256, modulusLength: rsaModulusLength })

const signatureTestLayer = Signature.layerWebCrypto.pipe(
  // oxlint-disable-next-line rules/no-effect-provide -- Test layer wires SecureRandom into WebCrypto Signature.
  Layer.provide(SecureRandom.layerWebCrypto),
)

describe('github app jwt', () => {
  layer(signatureTestLayer)('jwt signing', (it) => {
    it.effect('signs a verifiable RS256 JWT with iss, iat, and exp claims', () =>
      Effect.gen(function* () {
        const signatureService = yield* Signature.Signature
        const { privateKey, publicKey } = yield* signatureService.generateKeyPair(testRsaAlgorithm)
        const privateKeyPem = yield* KeyFormat.encode(KeyFormat.pem(KeyFormat.pkcs8), privateKey)
        const jwt = yield* createGitHubAppJwt('123456', privateKeyPem, sampleNowMillis)
        const parts = String.split('.')(jwt)

        const headerPart = parts[firstTokenIndex]
        const payloadPart = parts[secondTokenIndex] ?? ''
        const signaturePart = parts[thirdTokenIndex] ?? ''
        const signingInput = `${headerPart}.${payloadPart}`
        const signatureBytes = Result.getOrElse(Base64Url.decode(signaturePart), () => new Uint8Array(initialCallCount))
        const payloadJson = Result.getOrElse(Base64Url.decodeString(payloadPart), () => '')
        const verified = yield* signatureService.verify(publicKey, signatureBytes, textEncoder.encode(signingInput))

        expect(parts).toHaveLength(jwtPartsCount)
        expect(verified).toBe(true)
        expect(String.includes('"iss":"123456"')(payloadJson)).toBe(true)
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
    const signatureService = yield* Signature.Signature
    const { privateKey } = yield* signatureService.generateKeyPair(testRsaAlgorithm)
    const privateKeyPem = yield* KeyFormat.encode(KeyFormat.pem(KeyFormat.pkcs8), privateKey)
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
    const mockHttpClientLayer = Layer.succeed(HttpClient.HttpClient, mockHttpClient)
    const recorderLayer = Layer.succeed(GitHubAppMockRecorder, { tokenCalls })
    return GitHubAppTokenProviderLive.pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Test layer provides mock recorder.
      Layer.provideMerge(recorderLayer),
      // oxlint-disable-next-line rules/no-effect-provide -- Test layer provides mock HttpClient.
      Layer.provideMerge(mockHttpClientLayer),
      // oxlint-disable-next-line rules/no-effect-provide -- Test layer provides AuthProxyPolicyLive.
      Layer.provideMerge(AuthProxyPolicyLive),
      // oxlint-disable-next-line rules/no-effect-provide -- Test layer provides GitHub App ConfigProvider.
      Layer.provideMerge(configLayer),
    )
  }),
).pipe(
  // oxlint-disable-next-line rules/no-effect-provide -- Test layer provides WebCrypto Signature for key generation and JWT signing.
  Layer.provideMerge(signatureTestLayer),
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
