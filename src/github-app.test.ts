import { describe, expect, layer } from '@effect/vitest'
import { Array, Context, DateTime, Duration, Effect, Exit, Layer, Option, Redacted, Ref, Result, String } from 'effect'
import { Digest, KeyFormat, SecureRandom, Signature } from 'effect/crypto'
import { Base64Url } from 'effect/encoding'
import { HttpClient, HttpClientResponse, HttpServerResponse } from 'effect/http'
import { TestClock } from 'effect/testing'

import { createGitHubAppJwt, GitHubAppTokenProvider, GitHubAppTokenProviderLive } from './github-app.ts'
import { makeGitHubCredentialsLayer } from './github-credentials.ts'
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
const singleCallCount = 1
const installationTtlAdvanceMinutes = 11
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
  installationCalls: Ref.Ref<number>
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
    const installationCalls = yield* Ref.make(initialCallCount)
    const capturedUrls = yield* Ref.make<string[]>([])

    const mockHttpClient = HttpClient.make((request) =>
      Effect.gen(function* () {
        yield* Ref.update(capturedUrls, (urls) => Array.append(urls, request.url))
        if (String.includes('/app/installations?')(request.url)) {
          yield* Ref.update(installationCalls, (current) => current + callIncrement)
          const payload = JSON.stringify([
            { account: { login: 'totto2727-org' }, id: 42 },
            { account: { login: 'third-party-org' }, id: 99 },
          ])
          const response = HttpServerResponse.toWeb(
            HttpServerResponse.text(payload, { contentType: 'application/json', status: httpStatusOk }),
          )
          return HttpClientResponse.fromWeb(request, response)
        }
        const count = yield* Ref.updateAndGet(tokenCalls, (current) => current + callIncrement)
        const expiresAtIso = DateTime.formatIso(DateTime.makeUnsafe(oneHourMillis * count))
        const body = JSON.stringify({
          expires_at: expiresAtIso,
          token: `ghs_installation_token_${count}`,
        })
        const response = HttpServerResponse.toWeb(
          HttpServerResponse.text(body, { contentType: 'application/json', status: httpStatusCreated }),
        )
        return HttpClientResponse.fromWeb(request, response)
      }),
    )

    const credentialsLayer = makeGitHubCredentialsLayer({
      GH_APP_ID: '999',
      GH_APP_PRIVATE_KEY: privateKeyPem,
    })
    const mockHttpClientLayer = Layer.succeed(HttpClient.HttpClient, mockHttpClient)
    const recorderLayer = Layer.succeed(GitHubAppMockRecorder, { installationCalls, tokenCalls })
    return GitHubAppTokenProviderLive.pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Test layer provides mock recorder.
      Layer.provideMerge(recorderLayer),
      // oxlint-disable-next-line rules/no-effect-provide -- Test layer provides mock HttpClient.
      Layer.provideMerge(mockHttpClientLayer),
      // oxlint-disable-next-line rules/no-effect-provide -- Test layer provides AuthProxyPolicyLive.
      Layer.provideMerge(AuthProxyPolicyLive),
      // oxlint-disable-next-line rules/no-effect-provide -- Test layer provides typed GitHubCredentials.
      Layer.provideMerge(credentialsLayer),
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

describe('github app read token lookup', () => {
  layer(githubAppTestLayer)('read token lookup', (it) => {
    it.effect('returns a token only for allowed owners with an installation and caches misses for the TTL', () =>
      Effect.gen(function* () {
        const provider = yield* GitHubAppTokenProvider
        const { installationCalls, tokenCalls } = yield* GitHubAppMockRecorder
        const installed = yield* provider.findInstallationTokenForOwner('Totto2727-Org')
        const notInstalled = yield* provider.findInstallationTokenForOwner('totto2727-dotfiles')
        const notInstalledAgain = yield* provider.findInstallationTokenForOwner('totto2727-dotfiles')
        const externalInstalled = yield* provider.findInstallationTokenForOwner('third-party-org')
        const callsWithinTtl = yield* Ref.get(installationCalls)
        yield* TestClock.adjust(Duration.minutes(installationTtlAdvanceMinutes))
        const notInstalledAfterTtl = yield* provider.findInstallationTokenForOwner('totto2727-dotfiles')
        const callsAfterTtl = yield* Ref.get(installationCalls)
        const blockedWrite = yield* Effect.exit(provider.getInstallationTokenForOwner('totto2727-dotfiles'))
        const callsAfterWrite = yield* Ref.get(installationCalls)
        const finalTokenCalls = yield* Ref.get(tokenCalls)

        expect(Option.map(installed, Redacted.value)).toStrictEqual(Option.some('ghs_installation_token_1'))
        expect([notInstalled, notInstalledAgain, externalInstalled, notInstalledAfterTtl]).toStrictEqual([
          Option.none(),
          Option.none(),
          Option.none(),
          Option.none(),
        ])
        expect([callsWithinTtl, callsAfterTtl, callsAfterWrite]).toStrictEqual([
          singleCallCount,
          expectedRefreshCallCount,
          expectedRefreshCallCount + callIncrement,
        ])
        expect(Exit.isFailure(blockedWrite)).toBe(true)
        expect(finalTokenCalls).toBe(singleCallCount)
      }),
    )
  })
})
