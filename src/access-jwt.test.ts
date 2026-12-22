import { describe, expect, it } from '@effect/vitest'
import { DateTime, Effect, Ref } from 'effect'
import type { Scope } from 'effect'
import { HttpClientRequest } from 'effect/http'

import {
  generateTestRsaKeyPair,
  makeJwksHttpClient,
  makeTestNixCacheRuntime,
  signAccessJwt,
  testAccessAud,
  testAccessTeamDomain,
  withAccessJwt,
} from '#tests/access-jwt-harness.ts'
import type { TestAccessJwk } from '#tests/access-jwt-harness.ts'
import { invokeRuntimeFetch, runPromise } from '#tests/gateway-boundary.ts'
import { generateTestNixSigningKey, makeMockNixCacheBucket } from '#tests/nix-cache-harness.ts'

import type { AuthProxyRuntime } from './gateway-middleware.ts'
import { httpStatusForbidden, httpStatusInternalServerError, httpStatusOk } from './http-status.ts'
import { nixCacheDirectFetchHost } from './workers/nix-cache-runtime.ts'
import type { NixCacheProxyRuntimeEnv } from './workers/nix-cache-runtime.ts'

const millisPerSecond = 1000
const expiredOffsetSeconds = 60
const futureNbfOffsetSeconds = 120
const initialCount = 0
const expectedInitialFetchCount = 1
const expectedRotatedFetchCount = 2
const sampleCacheInfo = 'StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n'

const currentNowSeconds = Effect.sync(() => Math.floor(DateTime.toEpochMillis(DateTime.nowUnsafe()) / millisPerSecond))

const makeBaseEnv = (secretKey: string): NixCacheProxyRuntimeEnv => ({
  CF_ACCESS_AUD: testAccessAud,
  CF_ACCESS_TEAM_DOMAIN: testAccessTeamDomain,
  NIX_CACHE_BUCKET: makeMockNixCacheBucket().bucket,
  NIX_CACHE_SIGNING_KEY: secretKey,
})

describe('auth-proxy-nix-cache Access config fail-closed validation', () => {
  it.effect('returns 500 when CF_ACCESS_TEAM_DOMAIN or CF_ACCESS_AUD is missing, blank, or invalid', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const keyPair = yield* generateTestRsaKeyPair('kid-config-1')
        const keysRef = yield* Ref.make<TestAccessJwk[]>([keyPair.jwk])
        const fetchCountRef = yield* Ref.make(initialCount)
        const runtime = makeTestNixCacheRuntime(makeJwksHttpClient(keysRef, fetchCountRef))
        yield* Effect.addFinalizer(() => runPromise(runtime.dispose))

        const secretKey = yield* generateTestNixSigningKey('nix-cache-api.totto2727.dev-1')
        const baseEnv = makeBaseEnv(secretKey)
        const nowSeconds = yield* currentNowSeconds
        const jwt = yield* signAccessJwt({ keyPair, nowSeconds })
        const req = withAccessJwt(HttpClientRequest.get(`https://${nixCacheDirectFetchHost}/nix-cache-info`), jwt)

        const badEnvs: NixCacheProxyRuntimeEnv[] = [
          { ...baseEnv, CF_ACCESS_TEAM_DOMAIN: undefined },
          { ...baseEnv, CF_ACCESS_TEAM_DOMAIN: '   ' },
          { ...baseEnv, CF_ACCESS_TEAM_DOMAIN: `https://${testAccessTeamDomain}` },
          { ...baseEnv, CF_ACCESS_TEAM_DOMAIN: `${testAccessTeamDomain}/extra` },
          { ...baseEnv, CF_ACCESS_AUD: undefined },
          { ...baseEnv, CF_ACCESS_AUD: '   ' },
        ]
        const statuses = yield* Effect.forEach(badEnvs, (env) =>
          invokeRuntimeFetch(runtime, req, env).pipe(Effect.map((res) => res.status)),
        )

        expect(statuses).toStrictEqual([
          httpStatusInternalServerError,
          httpStatusInternalServerError,
          httpStatusInternalServerError,
          httpStatusInternalServerError,
          httpStatusInternalServerError,
          httpStatusInternalServerError,
        ])
        expect(yield* Ref.get(fetchCountRef)).toBe(initialCount)
      }),
    ),
  )
})

describe('auth-proxy-nix-cache Access JWT claim and signature validation', () => {
  it.effect('rejects missing, malformed, and claim-invalid JWTs with 403 before touching R2', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const keyPair = yield* generateTestRsaKeyPair('kid-claims-1')
        const keysRef = yield* Ref.make<TestAccessJwk[]>([keyPair.jwk])
        const fetchCountRef = yield* Ref.make(initialCount)
        const runtime = makeTestNixCacheRuntime(makeJwksHttpClient(keysRef, fetchCountRef))
        yield* Effect.addFinalizer(() => runPromise(runtime.dispose))

        const secretKey = yield* generateTestNixSigningKey('nix-cache-api.totto2727.dev-1')
        const mockBucket = makeMockNixCacheBucket()
        const env: NixCacheProxyRuntimeEnv = { ...makeBaseEnv(secretKey), NIX_CACHE_BUCKET: mockBucket.bucket }
        const nowSeconds = yield* currentNowSeconds
        const baseReq = HttpClientRequest.get(`https://${nixCacheDirectFetchHost}/nix-cache-info`)

        const invalidJwts = yield* Effect.all([
          signAccessJwt({ headerOverrides: { alg: 'HS256' }, keyPair, nowSeconds }),
          signAccessJwt({ keyPair, nowSeconds, payloadOverrides: { iss: 'https://evil.cloudflareaccess.com' } }),
          signAccessJwt({ keyPair, nowSeconds, payloadOverrides: { aud: ['other-aud'] } }),
          signAccessJwt({ keyPair, nowSeconds, payloadOverrides: { exp: nowSeconds - expiredOffsetSeconds } }),
          signAccessJwt({ keyPair, nowSeconds, payloadOverrides: { nbf: nowSeconds + futureNbfOffsetSeconds } }),
          signAccessJwt({ keyPair, nowSeconds, payloadOverrides: { common_name: '   ' } }),
          signAccessJwt({ keyPair, nowSeconds, payloadOverrides: { type: 'user' } }),
        ])
        const requests = [
          baseReq,
          withAccessJwt(baseReq, 'not-a-jwt'),
          ...invalidJwts.map((jwt) => withAccessJwt(baseReq, jwt)),
        ]
        const statuses = yield* Effect.forEach(requests, (req) =>
          invokeRuntimeFetch(runtime, req, env).pipe(Effect.map((res) => res.status)),
        )

        expect(statuses).toStrictEqual(requests.map(() => httpStatusForbidden))
        expect(mockBucket.getCount()).toBe(initialCount)
      }),
    ),
  )

  it.effect('rejects invalid signatures and JWKS fetch failures with 403', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const keyPair = yield* generateTestRsaKeyPair('kid-sig-1')
        const wrongKeyPair = yield* generateTestRsaKeyPair('kid-sig-1')
        const keysRef = yield* Ref.make<TestAccessJwk[]>([keyPair.jwk])
        const fetchCountRef = yield* Ref.make(initialCount)
        const failModeRef = yield* Ref.make(false)
        const runtime = makeTestNixCacheRuntime(makeJwksHttpClient(keysRef, fetchCountRef, failModeRef))
        yield* Effect.addFinalizer(() => runPromise(runtime.dispose))

        const secretKey = yield* generateTestNixSigningKey('nix-cache-api.totto2727.dev-1')
        const env = makeBaseEnv(secretKey)
        const nowSeconds = yield* currentNowSeconds
        const baseReq = HttpClientRequest.get(`https://${nixCacheDirectFetchHost}/nix-cache-info`)

        const wrongSigJwt = yield* signAccessJwt({ keyPair: wrongKeyPair, nowSeconds })
        const wrongSigRes = yield* invokeRuntimeFetch(runtime, withAccessJwt(baseReq, wrongSigJwt), env)

        yield* Ref.set(failModeRef, true)
        const unknownKidJwt = yield* signAccessJwt({ headerOverrides: { kid: 'kid-missing' }, keyPair, nowSeconds })
        const jwksDownRes = yield* invokeRuntimeFetch(runtime, withAccessJwt(baseReq, unknownKidJwt), env)

        expect([wrongSigRes.status, jwksDownRes.status]).toStrictEqual([httpStatusForbidden, httpStatusForbidden])
      }),
    ),
  )
})

interface RotationFixture {
  env: NixCacheProxyRuntimeEnv
  fetchCountRef: Ref.Ref<number>
  keysRef: Ref.Ref<TestAccessJwk[]>
  runtime: AuthProxyRuntime<NixCacheProxyRuntimeEnv>
}

const setupRotationFixture = (initialKeys: TestAccessJwk[]): Effect.Effect<RotationFixture, never, Scope.Scope> =>
  Effect.gen(function* () {
    const keysRef = yield* Ref.make<TestAccessJwk[]>(initialKeys)
    const fetchCountRef = yield* Ref.make(initialCount)
    const runtime = makeTestNixCacheRuntime(makeJwksHttpClient(keysRef, fetchCountRef))
    yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
    const secretKey = yield* generateTestNixSigningKey('nix-cache-api.totto2727.dev-1')
    const mockBucket = makeMockNixCacheBucket()
    yield* runPromise(async () => mockBucket.bucket.put('nix-cache-info', sampleCacheInfo))
    const env: NixCacheProxyRuntimeEnv = { ...makeBaseEnv(secretKey), NIX_CACHE_BUCKET: mockBucket.bucket }
    return { env, fetchCountRef, keysRef, runtime }
  })

describe('auth-proxy-nix-cache JWKS caching and key rotation', () => {
  it.effect('caches JWKS by teamDomain and performs a single forced refresh on rotated unknown kid', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const keyPairV1 = yield* generateTestRsaKeyPair('kid-v1')
        const keyPairV2 = yield* generateTestRsaKeyPair('kid-v2')
        const { env, fetchCountRef, keysRef, runtime } = yield* setupRotationFixture([keyPairV1.jwk])
        const nowSeconds = yield* currentNowSeconds

        const jwtV1 = yield* signAccessJwt({
          keyPair: keyPairV1,
          nowSeconds,
          payloadOverrides: { aud: testAccessAud, sub: '' },
        })
        const reqV1 = withAccessJwt(HttpClientRequest.get(`https://${nixCacheDirectFetchHost}/nix-cache-info`), jwtV1)
        const firstRead = yield* invokeRuntimeFetch(runtime, reqV1, env)
        const secondRead = yield* invokeRuntimeFetch(runtime, reqV1, env)
        const countAfterCacheHit = yield* Ref.get(fetchCountRef)

        yield* Ref.set(keysRef, [keyPairV1.jwk, keyPairV2.jwk])
        const jwtV2 = yield* signAccessJwt({ keyPair: keyPairV2, nowSeconds })
        const reqV2 = withAccessJwt(HttpClientRequest.get(`https://${nixCacheDirectFetchHost}/nix-cache-info`), jwtV2)
        const rotatedRead = yield* invokeRuntimeFetch(runtime, reqV2, env)
        const countAfterRotation = yield* Ref.get(fetchCountRef)

        expect([firstRead.status, secondRead.status, rotatedRead.status]).toStrictEqual([
          httpStatusOk,
          httpStatusOk,
          httpStatusOk,
        ])
        expect([countAfterCacheHit, countAfterRotation]).toStrictEqual([
          expectedInitialFetchCount,
          expectedRotatedFetchCount,
        ])
      }),
    ),
  )
})
