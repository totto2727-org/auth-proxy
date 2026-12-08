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
import { Base64 } from 'effect/encoding'
import { HttpClient, HttpClientResponse } from 'effect/http'
import { TestClock } from 'effect/testing'

import { createGitHubAppJwt, GitHubAppTokenProvider, GitHubAppTokenProviderLive } from './github-app.ts'

const rsaModulusLength = 2048
const rsaPublicExponent = new Uint8Array([1, 0, 1])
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
const base64BlockSize = 4
const textEncoder = new TextEncoder()

const runPromise = <A>(thunk: () => Promise<A>): Effect.Effect<A> =>
  Effect.promise(async () => {
    const result = await thunk()
    return result
  })

const verifyRsaSignature = async (
  publicKey: CryptoKey,
  signatureBytes: Uint8Array,
  signingInput: string,
): Promise<boolean> => {
  // oxlint-disable-next-line rules/no-raw-crypto -- Test verifies the generated RS256 signature with Web Crypto.
  const verified = await globalThis.crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    publicKey,
    new Uint8Array(signatureBytes),
    textEncoder.encode(signingInput),
  )
  return verified
}

const toPem = (label: string, der: Uint8Array): string =>
  `-----BEGIN ${label}-----\n${Base64.encode(der)}\n-----END ${label}-----`

const generateTestRsaKeyPair = async (): Promise<{
  privateKeyPem: string
  publicKey: CryptoKey
}> => {
  // oxlint-disable-next-line rules/no-raw-crypto -- Test generates an ephemeral RSA keypair to verify RS256 JWT signatures.
  const pair = await globalThis.crypto.subtle.generateKey(
    {
      hash: 'SHA-256',
      modulusLength: rsaModulusLength,
      name: 'RSASSA-PKCS1-v1_5',
      publicExponent: rsaPublicExponent,
    },
    true,
    ['sign', 'verify'],
  )
  // oxlint-disable-next-line rules/no-raw-crypto -- Test exports generated PKCS#8 private key to PEM.
  const pkcs8 = new Uint8Array(await globalThis.crypto.subtle.exportKey('pkcs8', pair.privateKey))
  return {
    privateKeyPem: toPem('PRIVATE KEY', pkcs8),
    publicKey: pair.publicKey,
  }
}

const decodeBase64UrlBytes = (segment: string): Uint8Array => {
  const remainder = segment.length % base64BlockSize
  const padding = remainder === initialCallCount ? '' : '='.repeat(base64BlockSize - remainder)
  const standard = String.replaceAll('_', '/')(String.replaceAll('-', '+')(`${segment}${padding}`))
  const decoded = Base64.decode(standard)
  return Result.isSuccess(decoded) ? decoded.success : new Uint8Array(initialCallCount)
}

describe('github app jwt', () => {
  layer(Layer.empty)('jwt signing', (it) => {
    it.effect('signs a verifiable RS256 JWT with iss, iat, and exp claims', () =>
      Effect.gen(function* () {
        const { privateKeyPem, publicKey } = yield* runPromise(generateTestRsaKeyPair)
        const jwt = yield* createGitHubAppJwt('123456', privateKeyPem, sampleNowMillis)
        const parts = String.split('.')(jwt)

        const headerPart = parts[firstTokenIndex]
        const payloadPart = parts[secondTokenIndex] ?? ''
        const signaturePart = parts[thirdTokenIndex] ?? ''
        const signingInput = `${headerPart}.${payloadPart}`
        const signatureBytes = decodeBase64UrlBytes(signaturePart)

        const verified = yield* runPromise(async () => {
          const result = await verifyRsaSignature(publicKey, signatureBytes, signingInput)
          return result
        })
        const payloadJson = new TextDecoder().decode(decodeBase64UrlBytes(payloadPart))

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
