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
  testAccessReadAud,
  testAccessTeamDomain,
  withAccessJwt,
} from '#tests/access-jwt-harness.ts'
import type { TestAccessJwk, TestRsaKeyPair } from '#tests/access-jwt-harness.ts'
import { invokeRuntimeFetch, runPromise } from '#tests/gateway-boundary.ts'
import { generateTestNixSigningKey, makeMockNixCacheBucket } from '#tests/nix-cache-harness.ts'

import type { AuthProxyRuntime } from './gateway-middleware.ts'
import { httpStatusForbidden, httpStatusInternalServerError, httpStatusOk } from './http-status.ts'
import { nixCacheDirectFetchHost, nixCacheDirectFetchReadHost } from './workers/nix-cache-runtime.ts'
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
  CF_ACCESS_READ_AUD: testAccessReadAud,
  CF_ACCESS_TEAM_DOMAIN: testAccessTeamDomain,
  NIX_CACHE_BUCKET: makeMockNixCacheBucket().bucket,
  NIX_CACHE_SIGNING_KEY: secretKey,
})

interface AccessConfigFixture {
  baseEnv: NixCacheProxyRuntimeEnv
  fetchCountRef: Ref.Ref<number>
  keyPair: TestRsaKeyPair
  mockBucket: ReturnType<typeof makeMockNixCacheBucket>
  nowSeconds: number
  runtime: AuthProxyRuntime<NixCacheProxyRuntimeEnv>
}

const setupAccessConfigFixture = (kid: string): Effect.Effect<AccessConfigFixture, never, Scope.Scope> =>
  Effect.gen(function* () {
    const keyPair = yield* generateTestRsaKeyPair(kid)
    const keysRef = yield* Ref.make<TestAccessJwk[]>([keyPair.jwk])
    const fetchCountRef = yield* Ref.make(initialCount)
    const runtime = makeTestNixCacheRuntime(makeJwksHttpClient(keysRef, fetchCountRef))
    yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
    const secretKey = yield* generateTestNixSigningKey('nix-cache-api.totto2727.dev-1')
    const mockBucket = makeMockNixCacheBucket()
    const baseEnv: NixCacheProxyRuntimeEnv = { ...makeBaseEnv(secretKey), NIX_CACHE_BUCKET: mockBucket.bucket }
    const nowSeconds = yield* currentNowSeconds
    return { baseEnv, fetchCountRef, keyPair, mockBucket, nowSeconds, runtime }
  })

describe('auth-proxy-nix-cache Access config fail-closed validation', () => {
  it.effect('returns 500 when CF_ACCESS_TEAM_DOMAIN or CF_ACCESS_AUD is missing, blank, or invalid', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { baseEnv, fetchCountRef, keyPair, nowSeconds, runtime } = yield* setupAccessConfigFixture('kid-config-1')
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

        expect(statuses).toStrictEqual(badEnvs.map(() => httpStatusInternalServerError))
        expect(yield* Ref.get(fetchCountRef)).toBe(initialCount)
      }),
    ),
  )

  it.effect('returns 500 on RO host for invalid team domain or CF_ACCESS_READ_AUD before method or JWKS checks', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { baseEnv, fetchCountRef, keyPair, nowSeconds, runtime } =
          yield* setupAccessConfigFixture('kid-config-ro')
        const readJwt = yield* signAccessJwt({
          keyPair,
          nowSeconds,
          payloadOverrides: { aud: [testAccessReadAud] },
        })
        const getReq = withAccessJwt(
          HttpClientRequest.get(`https://${nixCacheDirectFetchReadHost}/nix-cache-info`),
          readJwt,
        )
        const putBase = HttpClientRequest.put(`https://${nixCacheDirectFetchReadHost}/nix-cache-info`).pipe(
          HttpClientRequest.bodyText(sampleCacheInfo),
        )
        const badEnvs: NixCacheProxyRuntimeEnv[] = [
          { ...baseEnv, CF_ACCESS_TEAM_DOMAIN: undefined },
          { ...baseEnv, CF_ACCESS_TEAM_DOMAIN: '   ' },
          { ...baseEnv, CF_ACCESS_TEAM_DOMAIN: `https://${testAccessTeamDomain}` },
          { ...baseEnv, CF_ACCESS_READ_AUD: undefined },
          { ...baseEnv, CF_ACCESS_READ_AUD: '   ' },
        ]
        const getStatuses = yield* Effect.forEach(badEnvs, (env) =>
          invokeRuntimeFetch(runtime, getReq, env).pipe(Effect.map((res) => res.status)),
        )
        const putStatus = yield* invokeRuntimeFetch(runtime, withAccessJwt(putBase, readJwt), {
          ...baseEnv,
          CF_ACCESS_READ_AUD: undefined,
        }).pipe(Effect.map((res) => res.status))

        expect([...getStatuses, putStatus]).toStrictEqual(
          [...badEnvs, putBase].map(() => httpStatusInternalServerError),
        )
        expect(yield* Ref.get(fetchCountRef)).toBe(initialCount)
      }),
    ),
  )
})

describe('auth-proxy-nix-cache Access AUD independence and distinctness', () => {
  it.effect('validates CF_ACCESS_AUD and CF_ACCESS_READ_AUD independently per target host', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { baseEnv, keyPair, mockBucket, nowSeconds, runtime } =
          yield* setupAccessConfigFixture('kid-config-indep')
        yield* runPromise(async () => mockBucket.bucket.put('nix-cache-info', sampleCacheInfo))
        const rwJwt = yield* signAccessJwt({ keyPair, nowSeconds })
        const roJwt = yield* signAccessJwt({
          keyPair,
          nowSeconds,
          payloadOverrides: { aud: [testAccessReadAud] },
        })
        const rwReq = withAccessJwt(HttpClientRequest.get(`https://${nixCacheDirectFetchHost}/nix-cache-info`), rwJwt)
        const roReq = withAccessJwt(
          HttpClientRequest.get(`https://${nixCacheDirectFetchReadHost}/nix-cache-info`),
          roJwt,
        )
        const onlyRwEnv: NixCacheProxyRuntimeEnv = { ...baseEnv, CF_ACCESS_READ_AUD: undefined }
        const onlyRoEnv: NixCacheProxyRuntimeEnv = { ...baseEnv, CF_ACCESS_AUD: '   ' }
        const statuses = yield* Effect.all([
          invokeRuntimeFetch(runtime, rwReq, onlyRwEnv).pipe(Effect.map((res) => res.status)),
          invokeRuntimeFetch(runtime, roReq, onlyRwEnv).pipe(Effect.map((res) => res.status)),
          invokeRuntimeFetch(runtime, roReq, onlyRoEnv).pipe(Effect.map((res) => res.status)),
          invokeRuntimeFetch(runtime, rwReq, onlyRoEnv).pipe(Effect.map((res) => res.status)),
        ])

        expect(statuses).toStrictEqual([
          httpStatusOk,
          httpStatusInternalServerError,
          httpStatusOk,
          httpStatusInternalServerError,
        ])
      }),
    ),
  )

  it.effect('fails closed with 500 on both hosts when CF_ACCESS_AUD and CF_ACCESS_READ_AUD match after trimming', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { baseEnv, fetchCountRef, keyPair, mockBucket, nowSeconds, runtime } =
          yield* setupAccessConfigFixture('kid-config-dup')
        const jwt = yield* signAccessJwt({ keyPair, nowSeconds })
        const rwReq = withAccessJwt(HttpClientRequest.get(`https://${nixCacheDirectFetchHost}/nix-cache-info`), jwt)
        const roReq = withAccessJwt(HttpClientRequest.get(`https://${nixCacheDirectFetchReadHost}/nix-cache-info`), jwt)
        const exactDupEnv: NixCacheProxyRuntimeEnv = { ...baseEnv, CF_ACCESS_READ_AUD: testAccessAud }
        const paddedDupEnv: NixCacheProxyRuntimeEnv = { ...baseEnv, CF_ACCESS_READ_AUD: `  ${testAccessAud}  ` }
        const statuses = yield* Effect.all([
          invokeRuntimeFetch(runtime, rwReq, exactDupEnv).pipe(Effect.map((res) => res.status)),
          invokeRuntimeFetch(runtime, roReq, exactDupEnv).pipe(Effect.map((res) => res.status)),
          invokeRuntimeFetch(runtime, rwReq, paddedDupEnv).pipe(Effect.map((res) => res.status)),
          invokeRuntimeFetch(runtime, roReq, paddedDupEnv).pipe(Effect.map((res) => res.status)),
        ])

        expect(statuses).toStrictEqual([
          httpStatusInternalServerError,
          httpStatusInternalServerError,
          httpStatusInternalServerError,
          httpStatusInternalServerError,
        ])
        expect(yield* Ref.get(fetchCountRef)).toBe(initialCount)
        expect([mockBucket.getCount(), mockBucket.headCount(), mockBucket.putCount()]).toStrictEqual([
          initialCount,
          initialCount,
          initialCount,
        ])
      }),
    ),
  )
})

describe('auth-proxy-nix-cache cross-audience isolation', () => {
  it.effect('rejects RW JWT on RO host and RO JWT on RW host with 403 before touching R2', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const keyPair = yield* generateTestRsaKeyPair('kid-cross-aud')
        const keysRef = yield* Ref.make<TestAccessJwk[]>([keyPair.jwk])
        const fetchCountRef = yield* Ref.make(initialCount)
        const runtime = makeTestNixCacheRuntime(makeJwksHttpClient(keysRef, fetchCountRef))
        yield* Effect.addFinalizer(() => runPromise(runtime.dispose))

        const secretKey = yield* generateTestNixSigningKey('nix-cache-api.totto2727.dev-1')
        const mockBucket = makeMockNixCacheBucket()
        const env: NixCacheProxyRuntimeEnv = { ...makeBaseEnv(secretKey), NIX_CACHE_BUCKET: mockBucket.bucket }
        const nowSeconds = yield* currentNowSeconds
        const rwJwt = yield* signAccessJwt({ keyPair, nowSeconds })
        const roJwt = yield* signAccessJwt({
          keyPair,
          nowSeconds,
          payloadOverrides: { aud: [testAccessReadAud] },
        })

        const rwOnRo = yield* invokeRuntimeFetch(
          runtime,
          withAccessJwt(HttpClientRequest.get(`https://${nixCacheDirectFetchReadHost}/nix-cache-info`), rwJwt),
          env,
        )
        const roOnRw = yield* invokeRuntimeFetch(
          runtime,
          withAccessJwt(HttpClientRequest.get(`https://${nixCacheDirectFetchHost}/nix-cache-info`), roJwt),
          env,
        )

        expect([rwOnRo.status, roOnRw.status]).toStrictEqual([httpStatusForbidden, httpStatusForbidden])
        expect([mockBucket.getCount(), mockBucket.headCount(), mockBucket.putCount()]).toStrictEqual([
          initialCount,
          initialCount,
          initialCount,
        ])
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

  it.effect('shares the teamDomain-keyed JWKS cache across RW and RO DirectFetch hosts', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const keyPair = yield* generateTestRsaKeyPair('kid-shared-jwks')
        const { env, fetchCountRef, runtime } = yield* setupRotationFixture([keyPair.jwk])
        const nowSeconds = yield* currentNowSeconds

        const rwJwt = yield* signAccessJwt({ keyPair, nowSeconds })
        const roJwt = yield* signAccessJwt({
          keyPair,
          nowSeconds,
          payloadOverrides: { aud: [testAccessReadAud] },
        })
        const rwRead = yield* invokeRuntimeFetch(
          runtime,
          withAccessJwt(HttpClientRequest.get(`https://${nixCacheDirectFetchHost}/nix-cache-info`), rwJwt),
          env,
        )
        const roRead = yield* invokeRuntimeFetch(
          runtime,
          withAccessJwt(HttpClientRequest.get(`https://${nixCacheDirectFetchReadHost}/nix-cache-info`), roJwt),
          env,
        )

        expect([rwRead.status, roRead.status]).toStrictEqual([httpStatusOk, httpStatusOk])
        expect(yield* Ref.get(fetchCountRef)).toBe(expectedInitialFetchCount)
      }),
    ),
  )
})
