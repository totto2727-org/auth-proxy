import type { GatewayMiddlewareContext } from '@cloudflare/zt-types'
import { describe, expect, it } from '@effect/vitest'
import { DateTime, Effect, Ref, Stream, String } from 'effect'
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
import { invokeGateway, invokeRuntimeFetch, makeTestGatewayContext, runPromise } from '#tests/gateway-boundary.ts'
import {
  generateTestNixSigningKey,
  makeMockCloudflareCache,
  makeMockFixedLengthStreamTracker,
  makeMockNixCacheBucket,
} from '#tests/nix-cache-harness.ts'
import type { MockCloudflareCache, MockFixedLengthStreamTracker, MockNixCacheBucket } from '#tests/nix-cache-harness.ts'

import type { AuthProxyRuntime } from './gateway-middleware.ts'
import { httpStatusForbidden, httpStatusOk } from './http-status.ts'
import { nixCacheDirectFetchHost, nixCacheGatewayHost } from './workers/nix-cache-runtime.ts'
import type { NixCacheProxyRuntimeEnv } from './workers/nix-cache-runtime.ts'

const millisPerSecond = 1000
const initialCount = 0
const textEncoder = new TextEncoder()
const sampleStoreHash = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
const sampleNarFilename = '0zl4kkyb294xx5rlr445svgb0mmpqzdms37qcifqkr21x506ligs.nar.xz'
const sampleNarHash = 'sha256:0bmf79v1g610k6cbz9r5vriraj64k58fd4p9d9fnnapq1wnfwam6'
const sampleStorePath = `/nix/store/${sampleStoreHash}-ci-pkg`
const sampleCacheInfo = 'StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n'

const sampleNarinfoBody = [
  `StorePath: ${sampleStorePath}`,
  `URL: nar/${sampleNarFilename}`,
  'Compression: xz',
  `FileHash: sha256:0zl4kkyb294xx5rlr445svgb0mmpqzdms37qcifqkr21x506ligs`,
  'FileSize: 212',
  `NarHash: ${sampleNarHash}`,
  'NarSize: 224',
  'References: ',
  '',
].join('\n')

const currentNowSeconds = Effect.sync(() => Math.floor(DateTime.toEpochMillis(DateTime.nowUnsafe()) / millisPerSecond))

const makeGatewayCtx = (host: string, pathname: string): GatewayMiddlewareContext =>
  makeTestGatewayContext({ host, uri: `https://${host}${pathname}` })

interface DirectFetchFixture {
  env: NixCacheProxyRuntimeEnv
  fixedTracker: MockFixedLengthStreamTracker
  mockBucket: MockNixCacheBucket
  mockCache: MockCloudflareCache
  runtime: AuthProxyRuntime<NixCacheProxyRuntimeEnv>
  validJwt: string
}

const makeDirectFetchFixture = (kid: string): Effect.Effect<DirectFetchFixture, never, Scope.Scope> =>
  Effect.gen(function* () {
    const keyPair = yield* generateTestRsaKeyPair(kid)
    const keysRef = yield* Ref.make<TestAccessJwk[]>([keyPair.jwk])
    const fetchCountRef = yield* Ref.make(initialCount)
    const runtime = makeTestNixCacheRuntime(makeJwksHttpClient(keysRef, fetchCountRef))
    yield* Effect.addFinalizer(() => runPromise(runtime.dispose))

    const secretKey = yield* generateTestNixSigningKey('nix-cache-api.totto2727.dev-1')
    const mockBucket = makeMockNixCacheBucket({ requireKnownLengthStream: true })
    const fixedTracker = makeMockFixedLengthStreamTracker()
    const mockCache = makeMockCloudflareCache()
    const env: NixCacheProxyRuntimeEnv = {
      CF_ACCESS_AUD: testAccessAud,
      CF_ACCESS_TEAM_DOMAIN: testAccessTeamDomain,
      NIX_CACHE_BUCKET: mockBucket.bucket,
      NIX_CACHE_SIGNING_KEY: secretKey,
      cache: mockCache.cache,
      createFixedLengthStream: fixedTracker.createFixedLengthStream,
      waitUntil: mockCache.waitUntil,
    }
    const nowSeconds = yield* currentNowSeconds
    const validJwt = yield* signAccessJwt({ keyPair, nowSeconds })
    return { env, fixedTracker, mockBucket, mockCache, runtime, validJwt }
  })

describe('auth-proxy-nix-cache cross-entrypoint host isolation', () => {
  it.effect('rejects nix-cache-ci on GatewayHandle and nix-cache-api on DirectFetch with 403', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { env, mockBucket, runtime, validJwt } = yield* makeDirectFetchFixture('kid-iso-1')
        yield* runPromise(async () => mockBucket.bucket.put('nix-cache-info', sampleCacheInfo))

        const ciReq = withAccessJwt(
          HttpClientRequest.get(`https://${nixCacheDirectFetchHost}/nix-cache-info`),
          validJwt,
        )
        const gatewayToCi = yield* invokeGateway({
          context: makeGatewayCtx(nixCacheDirectFetchHost, '/nix-cache-info'),
          env,
          request: ciReq,
          runtime,
        })
        const apiReq = withAccessJwt(HttpClientRequest.get(`https://${nixCacheGatewayHost}/nix-cache-info`), validJwt)
        const fetchToApi = yield* invokeRuntimeFetch(runtime, apiReq, env)

        expect([gatewayToCi.status, fetchToApi.status]).toStrictEqual([httpStatusForbidden, httpStatusForbidden])
        expect(mockBucket.getCount()).toBe(initialCount)
      }),
    ),
  )
})

describe('auth-proxy-nix-cache DirectFetch cache-info and Cache API invalidation', () => {
  it.effect('serves DirectFetch cache-info writes with shared Cache API invalidation to GatewayHandle', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { env, mockCache, runtime, validJwt } = yield* makeDirectFetchFixture('kid-e2e-info')
        const seedReq = HttpClientRequest.put(`https://${nixCacheGatewayHost}/nix-cache-info`).pipe(
          HttpClientRequest.bodyText('StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 50\n'),
        )
        yield* invokeGateway({
          context: makeGatewayCtx(nixCacheGatewayHost, '/nix-cache-info'),
          env,
          request: seedReq,
          runtime,
        })
        yield* invokeGateway({
          context: makeGatewayCtx(nixCacheGatewayHost, '/nix-cache-info'),
          env,
          request: HttpClientRequest.get(`https://${nixCacheGatewayHost}/nix-cache-info`),
          runtime,
        })
        yield* runPromise(mockCache.flush)

        const putCiReq = HttpClientRequest.put(`https://${nixCacheDirectFetchHost}/nix-cache-info`).pipe(
          HttpClientRequest.bodyText(sampleCacheInfo),
        )
        const ciPut = yield* invokeRuntimeFetch(runtime, withAccessJwt(putCiReq, validJwt), env)
        const ciGet = yield* invokeRuntimeFetch(
          runtime,
          withAccessJwt(HttpClientRequest.get(`https://${nixCacheDirectFetchHost}/nix-cache-info`), validJwt),
          env,
        )
        const gwGet = yield* invokeGateway({
          context: makeGatewayCtx(nixCacheGatewayHost, '/nix-cache-info'),
          env,
          request: HttpClientRequest.get(`https://${nixCacheGatewayHost}/nix-cache-info`),
          runtime,
        })

        expect([ciPut.status, ciGet.status, gwGet.status]).toStrictEqual([httpStatusOk, httpStatusOk, httpStatusOk])
        expect([ciGet.bodyText, gwGet.bodyText]).toStrictEqual([sampleCacheInfo, sampleCacheInfo])
      }),
    ),
  )
})

describe('auth-proxy-nix-cache DirectFetch NAR and signed narinfo uploads', () => {
  it.effect(
    'supports DirectFetch PUT /nar/* (fixed + chunked) and signed PUT /:hash.narinfo readable via Gateway',
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const { env, fixedTracker, runtime, validJwt } = yield* makeDirectFetchFixture('kid-e2e-nar')

          const fixedBody = 'ci-fixed-length-nar-payload'
          const fixedReq = HttpClientRequest.put(`https://${nixCacheDirectFetchHost}/nar/${sampleNarFilename}`).pipe(
            HttpClientRequest.bodyText(fixedBody),
          )
          const ciPutFixed = yield* invokeRuntimeFetch(runtime, withAccessJwt(fixedReq, validJwt), env)

          const chunkedBody = 'ci-chunked-nar-payload'
          const chunkedStream = Stream.make(textEncoder.encode(chunkedBody))
          const chunkedReq = HttpClientRequest.put(`https://${nixCacheDirectFetchHost}/nar/${sampleNarFilename}`).pipe(
            HttpClientRequest.bodyStream(chunkedStream),
          )
          const ciPutChunked = yield* invokeRuntimeFetch(runtime, withAccessJwt(chunkedReq, validJwt), env)

          const narinfoReq = HttpClientRequest.put(
            `https://${nixCacheDirectFetchHost}/${sampleStoreHash}.narinfo`,
          ).pipe(HttpClientRequest.bodyText(sampleNarinfoBody))
          const ciPutNarinfo = yield* invokeRuntimeFetch(runtime, withAccessJwt(narinfoReq, validJwt), env)

          const gwGetNar = yield* invokeGateway({
            context: makeGatewayCtx(nixCacheGatewayHost, `/nar/${sampleNarFilename}`),
            env,
            request: HttpClientRequest.get(`https://${nixCacheGatewayHost}/nar/${sampleNarFilename}`),
            runtime,
          })
          const gwGetNarinfo = yield* invokeGateway({
            context: makeGatewayCtx(nixCacheGatewayHost, `/${sampleStoreHash}.narinfo`),
            env,
            request: HttpClientRequest.get(`https://${nixCacheGatewayHost}/${sampleStoreHash}.narinfo`),
            runtime,
          })

          expect([
            ciPutFixed.status,
            ciPutChunked.status,
            ciPutNarinfo.status,
            gwGetNar.status,
            gwGetNarinfo.status,
          ]).toStrictEqual([httpStatusOk, httpStatusOk, httpStatusOk, httpStatusOk, httpStatusOk])
          expect(gwGetNar.bodyText).toBe(chunkedBody)
          expect(fixedTracker.createdLengths()).toStrictEqual([fixedBody.length])
          expect(String.includes('Sig: nix-cache-api.totto2727.dev-1:')(gwGetNarinfo.bodyText)).toBe(true)
        }),
      ),
  )
})
