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
  testAccessReadAud,
  testAccessTeamDomain,
  withAccessJwt,
} from '#tests/access-jwt-harness.ts'
import type { TestAccessJwk } from '#tests/access-jwt-harness.ts'
import { invokeGateway, invokeRuntimeFetch, makeTestGatewayContext, runPromise } from '#tests/gateway-boundary.ts'
import type { GatewayResponseSnapshot } from '#tests/gateway-boundary.ts'
import {
  generateTestNixSigningKey,
  makeMockCloudflareCache,
  makeMockFixedLengthStreamTracker,
  makeMockNixCacheBucket,
} from '#tests/nix-cache-harness.ts'
import type { MockCloudflareCache, MockFixedLengthStreamTracker, MockNixCacheBucket } from '#tests/nix-cache-harness.ts'

import type { AuthProxyRuntime } from './gateway-middleware.ts'
import {
  httpStatusBadRequest,
  httpStatusForbidden,
  httpStatusNotFound,
  httpStatusNotModified,
  httpStatusOk,
  httpStatusPartialContent,
  httpStatusPreconditionFailed,
  httpStatusRangeNotSatisfiable,
} from './http-status.ts'
import {
  nixCacheDirectFetchHost,
  nixCacheDirectFetchReadHost,
  nixCacheGatewayHost,
} from './workers/nix-cache-runtime.ts'
import type { NixCacheProxyRuntimeEnv } from './workers/nix-cache-runtime.ts'

const millisPerSecond = 1000
const initialCount = 0
const expectedSingleHit = 1
const textEncoder = new TextEncoder()
const sampleStoreHash = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
const missingStoreHash = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
const sampleNarFilename = '0zl4kkyb294xx5rlr445svgb0mmpqzdms37qcifqkr21x506ligs.nar.xz'
const sampleNarHash = 'sha256:0bmf79v1g610k6cbz9r5vriraj64k58fd4p9d9fnnapq1wnfwam6'
const sampleStorePath = `/nix/store/${sampleStoreHash}-ci-pkg`
const sampleCacheInfo = 'StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n'
const seededCacheInfo = 'StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 50\n'
const updatedCacheInfo = 'StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 30\n'
const sampleNarPayload = '0123456789abcdef'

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
  validReadJwt: string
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
      CF_ACCESS_READ_AUD: testAccessReadAud,
      CF_ACCESS_TEAM_DOMAIN: testAccessTeamDomain,
      NIX_CACHE_BUCKET: mockBucket.bucket,
      NIX_CACHE_SIGNING_KEY: secretKey,
      cache: mockCache.cache,
      createFixedLengthStream: fixedTracker.createFixedLengthStream,
      waitUntil: mockCache.waitUntil,
    }
    const nowSeconds = yield* currentNowSeconds
    const validJwt = yield* signAccessJwt({ keyPair, nowSeconds })
    const validReadJwt = yield* signAccessJwt({
      keyPair,
      nowSeconds,
      payloadOverrides: { aud: [testAccessReadAud] },
    })
    return { env, fixedTracker, mockBucket, mockCache, runtime, validJwt, validReadJwt }
  })

describe('auth-proxy-nix-cache cross-entrypoint host isolation', () => {
  it.effect(
    'rejects nix-cache-ci and nix-cache-ci-read on GatewayHandle and nix-cache-api on DirectFetch with 403',
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const { env, mockBucket, runtime, validJwt, validReadJwt } = yield* makeDirectFetchFixture('kid-iso-1')
          yield* runPromise(async () => mockBucket.bucket.put('nix-cache-info', sampleCacheInfo))
          const putCountAfterSeed = mockBucket.putCount()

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
          const roReq = withAccessJwt(
            HttpClientRequest.get(`https://${nixCacheDirectFetchReadHost}/nix-cache-info`),
            validReadJwt,
          )
          const gatewayToCiRead = yield* invokeGateway({
            context: makeGatewayCtx(nixCacheDirectFetchReadHost, '/nix-cache-info'),
            env,
            request: roReq,
            runtime,
          })
          const apiReq = withAccessJwt(HttpClientRequest.get(`https://${nixCacheGatewayHost}/nix-cache-info`), validJwt)
          const fetchToApi = yield* invokeRuntimeFetch(runtime, apiReq, env)
          const apiReadReq = withAccessJwt(
            HttpClientRequest.get(`https://${nixCacheGatewayHost}/nix-cache-info`),
            validReadJwt,
          )
          const fetchReadToApi = yield* invokeRuntimeFetch(runtime, apiReadReq, env)

          expect([gatewayToCi.status, gatewayToCiRead.status, fetchToApi.status, fetchReadToApi.status]).toStrictEqual([
            httpStatusForbidden,
            httpStatusForbidden,
            httpStatusForbidden,
            httpStatusForbidden,
          ])
          expect([mockBucket.getCount(), mockBucket.headCount(), mockBucket.putCount()]).toStrictEqual([
            initialCount,
            initialCount,
            putCountAfterSeed,
          ])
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

const rwPutText = (pathname: string, body: string, jwt: string): HttpClientRequest.HttpClientRequest => {
  const req = HttpClientRequest.put(`https://${nixCacheDirectFetchHost}${pathname}`).pipe(
    HttpClientRequest.bodyText(body),
  )
  return withAccessJwt(req, jwt)
}

const roGet = (pathname: string, jwt: string, header?: [string, string]): HttpClientRequest.HttpClientRequest => {
  const base = HttpClientRequest.get(`https://${nixCacheDirectFetchReadHost}${pathname}`)
  const withHeader = header ? HttpClientRequest.setHeader(header[0], header[1])(base) : base
  return withAccessJwt(withHeader, jwt)
}

const roHead = (pathname: string, jwt: string): HttpClientRequest.HttpClientRequest =>
  withAccessJwt(HttpClientRequest.head(`https://${nixCacheDirectFetchReadHost}${pathname}`), jwt)

const seedObjectsViaRwHost = (fixture: DirectFetchFixture): Effect.Effect<void> =>
  Effect.gen(function* () {
    const { env, runtime, validJwt } = fixture
    yield* invokeRuntimeFetch(runtime, rwPutText('/nix-cache-info', sampleCacheInfo, validJwt), env)
    yield* invokeRuntimeFetch(runtime, rwPutText(`/nar/${sampleNarFilename}`, sampleNarPayload, validJwt), env)
    yield* invokeRuntimeFetch(runtime, rwPutText(`/${sampleStoreHash}.narinfo`, sampleNarinfoBody, validJwt), env)
  })

describe('auth-proxy-nix-cache read-only DirectFetch GET and HEAD', () => {
  it.effect('serves GET and HEAD for cache-info, narinfo, nar, and returns 404 for missing objects', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const fixture = yield* makeDirectFetchFixture('kid-ro-read')
        const { env, runtime, validReadJwt } = fixture
        yield* seedObjectsViaRwHost(fixture)

        const responses = yield* Effect.all([
          invokeRuntimeFetch(runtime, roGet('/nix-cache-info', validReadJwt), env),
          invokeRuntimeFetch(runtime, roHead('/nix-cache-info', validReadJwt), env),
          invokeRuntimeFetch(runtime, roGet(`/${sampleStoreHash}.narinfo`, validReadJwt), env),
          invokeRuntimeFetch(runtime, roHead(`/${sampleStoreHash}.narinfo`, validReadJwt), env),
          invokeRuntimeFetch(runtime, roGet(`/nar/${sampleNarFilename}`, validReadJwt), env),
          invokeRuntimeFetch(runtime, roHead(`/nar/${sampleNarFilename}`, validReadJwt), env),
          invokeRuntimeFetch(runtime, roGet(`/${missingStoreHash}.narinfo`, validReadJwt), env),
        ])
        const [getInfo, headInfo, getNarinfo, headNarinfo, getNar, headNar] = responses

        expect(responses.map((res) => res.status)).toStrictEqual([
          httpStatusOk,
          httpStatusOk,
          httpStatusOk,
          httpStatusOk,
          httpStatusOk,
          httpStatusOk,
          httpStatusNotFound,
        ])
        expect([getInfo.bodyText, headInfo.bodyText, getNar.bodyText, headNar.bodyText]).toStrictEqual([
          sampleCacheInfo,
          '',
          sampleNarPayload,
          '',
        ])
        expect([
          headNarinfo.bodyText,
          String.includes('Sig: nix-cache-api.totto2727.dev-1:')(getNarinfo.bodyText),
        ]).toStrictEqual(['', true])
      }),
    ),
  )

  it.effect('serves Range, conditional requests, and enforces path and query validation', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const fixture = yield* makeDirectFetchFixture('kid-ro-range')
        const { env, runtime, validReadJwt } = fixture
        yield* seedObjectsViaRwHost(fixture)

        const headNar = yield* invokeRuntimeFetch(runtime, roHead(`/nar/${sampleNarFilename}`, validReadJwt), env)
        const narEtag = headNar.headers['etag'] ?? ''
        const responses = yield* Effect.all([
          invokeRuntimeFetch(runtime, roGet(`/nar/${sampleNarFilename}`, validReadJwt, ['range', 'bytes=2-5']), env),
          invokeRuntimeFetch(
            runtime,
            roGet(`/nar/${sampleNarFilename}`, validReadJwt, ['range', 'bytes=999-1000']),
            env,
          ),
          invokeRuntimeFetch(
            runtime,
            roGet(`/nar/${sampleNarFilename}`, validReadJwt, ['if-none-match', narEtag]),
            env,
          ),
          invokeRuntimeFetch(
            runtime,
            roGet(`/nar/${sampleNarFilename}`, validReadJwt, ['if-match', '"wrong-etag"']),
            env,
          ),
          invokeRuntimeFetch(runtime, roGet('/nix-cache-info?foo=bar', validReadJwt), env),
          invokeRuntimeFetch(runtime, roGet('/nar/evil.txt', validReadJwt), env),
          invokeRuntimeFetch(runtime, roGet('/unknown/deep/path', validReadJwt), env),
        ])
        const [range] = responses

        expect(responses.map((res) => res.status)).toStrictEqual([
          httpStatusPartialContent,
          httpStatusRangeNotSatisfiable,
          httpStatusNotModified,
          httpStatusPreconditionFailed,
          httpStatusBadRequest,
          httpStatusNotFound,
          httpStatusForbidden,
        ])
        expect([range.bodyText, range.headers['content-range']]).toStrictEqual([
          '2345',
          `bytes 2-5/${sampleNarPayload.length}`,
        ])
      }),
    ),
  )
})

describe('auth-proxy-nix-cache read-only DirectFetch write denial and cache invalidation', () => {
  it.effect('rejects PUT, POST, DELETE, PATCH, and OPTIONS on RO host with 403 and zero R2 calls', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { env, mockBucket, runtime, validReadJwt } = yield* makeDirectFetchFixture('kid-ro-deny-writes')
        const deniedRequests = [
          HttpClientRequest.put(`https://${nixCacheDirectFetchReadHost}/nix-cache-info`).pipe(
            HttpClientRequest.bodyText(sampleCacheInfo),
          ),
          HttpClientRequest.put(`https://${nixCacheDirectFetchReadHost}/${sampleStoreHash}.narinfo`).pipe(
            HttpClientRequest.bodyText(sampleNarinfoBody),
          ),
          HttpClientRequest.put(`https://${nixCacheDirectFetchReadHost}/nar/${sampleNarFilename}`).pipe(
            HttpClientRequest.bodyText(sampleNarPayload),
          ),
          HttpClientRequest.post(`https://${nixCacheDirectFetchReadHost}/nix-cache-info`).pipe(
            HttpClientRequest.bodyText(sampleCacheInfo),
          ),
          HttpClientRequest.delete(`https://${nixCacheDirectFetchReadHost}/nix-cache-info`),
          HttpClientRequest.patch(`https://${nixCacheDirectFetchReadHost}/nix-cache-info`).pipe(
            HttpClientRequest.bodyText(sampleCacheInfo),
          ),
          HttpClientRequest.options(`https://${nixCacheDirectFetchReadHost}/nix-cache-info`),
        ]
        const statuses = yield* Effect.forEach(deniedRequests, (req) =>
          invokeRuntimeFetch(runtime, withAccessJwt(req, validReadJwt), env).pipe(Effect.map((res) => res.status)),
        )

        expect(statuses).toStrictEqual(deniedRequests.map(() => httpStatusForbidden))
        expect([mockBucket.getCount(), mockBucket.headCount(), mockBucket.putCount()]).toStrictEqual([
          initialCount,
          initialCount,
          initialCount,
        ])
        expect([
          mockBucket.rawBytes('nix-cache-info'),
          mockBucket.rawBytes(`${sampleStoreHash}.narinfo`),
          mockBucket.rawBytes(`nar/${sampleNarFilename}`),
        ]).toStrictEqual([undefined, undefined, undefined])
      }),
    ),
  )

  it.effect('invalidates shared Cache API entries read on RO host after RW DirectFetch and Gateway writes', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { env, mockCache, runtime, validJwt, validReadJwt } = yield* makeDirectFetchFixture('kid-ro-cache')
        const gwPut = (body: string): Effect.Effect<GatewayResponseSnapshot> =>
          invokeGateway({
            context: makeGatewayCtx(nixCacheGatewayHost, '/nix-cache-info'),
            env,
            request: HttpClientRequest.put(`https://${nixCacheGatewayHost}/nix-cache-info`).pipe(
              HttpClientRequest.bodyText(body),
            ),
            runtime,
          })
        yield* gwPut(seededCacheInfo)
        const roInitial = yield* invokeRuntimeFetch(runtime, roGet('/nix-cache-info', validReadJwt), env)
        yield* runPromise(mockCache.flush)
        const roCached = yield* invokeRuntimeFetch(runtime, roGet('/nix-cache-info', validReadJwt), env)
        const hitsAfterCachedRead = mockCache.hitCount()

        yield* invokeRuntimeFetch(runtime, rwPutText('/nix-cache-info', sampleCacheInfo, validJwt), env)
        const roAfterCiWrite = yield* invokeRuntimeFetch(runtime, roGet('/nix-cache-info', validReadJwt), env)
        yield* runPromise(mockCache.flush)
        yield* gwPut(updatedCacheInfo)
        const roAfterGatewayWrite = yield* invokeRuntimeFetch(runtime, roGet('/nix-cache-info', validReadJwt), env)

        expect([roInitial.status, roCached.status, roAfterCiWrite.status, roAfterGatewayWrite.status]).toStrictEqual([
          httpStatusOk,
          httpStatusOk,
          httpStatusOk,
          httpStatusOk,
        ])
        expect([
          roInitial.bodyText,
          roCached.bodyText,
          roAfterCiWrite.bodyText,
          roAfterGatewayWrite.bodyText,
        ]).toStrictEqual([seededCacheInfo, seededCacheInfo, sampleCacheInfo, updatedCacheInfo])
        expect(hitsAfterCachedRead).toBe(expectedSingleHit)
      }),
    ),
  )
})
