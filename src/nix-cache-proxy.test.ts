import type { GatewayMiddlewareContext } from '@cloudflare/zt-types'
import { describe, expect, it } from '@effect/vitest'
import { Array, Effect, Option, Result, String } from 'effect'
import { HttpClientRequest, HttpServerResponse } from 'effect/http'

import { invokeGateway, invokeRuntimeFetch, makeTestGatewayContext, runPromise } from '#tests/gateway-boundary.ts'
import {
  convertSecretKeyWithNixCli,
  generateTestNixSigningKey,
  makeMockCloudflareCache,
  makeMockNixCacheBucket,
  runWithSignature,
  verifyNarinfoWithNixCli,
} from '#tests/nix-cache-harness.ts'

import {
  httpStatusBadRequest,
  httpStatusForbidden,
  httpStatusInternalServerError,
  httpStatusMethodNotAllowed,
  httpStatusNotFound,
  httpStatusNotModified,
  httpStatusOk,
  httpStatusPartialContent,
  httpStatusPayloadTooLarge,
  httpStatusPreconditionFailed,
  httpStatusRangeNotSatisfiable,
} from './http-status.ts'
import {
  computeNarinfoFingerprint,
  parseAndSignNarinfo,
  parseAndValidateNixCacheInfo,
  resolveNixCacheObjectTarget,
} from './nix-cache-format.ts'
import { maxNarUploadBytes } from './nix-cache-proxy.ts'
import { deriveNixPublicKey, parseNixSigningKey, verifyNixSignature } from './nix-cache-signing.ts'
import { createNixCacheProxyRuntime } from './workers/nix-cache-runtime.ts'
import type { NixCacheProxyRuntimeEnv } from './workers/nix-cache-runtime.ts'

const nixCacheHost = 'nix-cache-api.totto2727.dev'
const sampleStoreHash = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
const sampleNarFilename = '0zl4kkyb294xx5rlr445svgb0mmpqzdms37qcifqkr21x506ligs.nar.xz'
const sampleNarHash = 'sha256:0bmf79v1g610k6cbz9r5vriraj64k58fd4p9d9fnnapq1wnfwam6'
const sampleStorePath = `/nix/store/${sampleStoreHash}-example-pkg`
const sampleRefB = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-dep-b'
const sampleRefC = 'cccccccccccccccccccccccccccccccc-dep-c'

const sampleNarinfoBody = [
  `StorePath: ${sampleStorePath}`,
  `URL: nar/${sampleNarFilename}`,
  'Compression: xz',
  `FileHash: sha256:0zl4kkyb294xx5rlr445svgb0mmpqzdms37qcifqkr21x506ligs`,
  'FileSize: 212',
  `NarHash: ${sampleNarHash}`,
  'NarSize: 224',
  `References: ${sampleRefC} ${sampleRefB}`,
  '',
].join('\n')

const sampleCacheInfo = 'StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n'
const expectedNextCallCount = 0
const expectedSingleStep = 1
const expectedTwoSigs = 2
const oversizedBytesStep = 1

const makeGatewayContext = (pathname: string): GatewayMiddlewareContext =>
  makeTestGatewayContext({
    host: nixCacheHost,
    uri: `https://${nixCacheHost}${pathname}`,
  })

const extractSigLines = (narinfoText: string): string[] =>
  Array.filter(String.split(narinfoText, '\n'), String.startsWith('Sig: '))

describe('nix-cache signing and format helpers', () => {
  it.effect('derives public key, replaces same-key Sig, and verifies Ed25519 signature', () =>
    Effect.gen(function* () {
      const secretKey = yield* generateTestNixSigningKey('nix-cache-api.totto2727.dev-1')
      const publicKey = yield* deriveNixPublicKey(secretKey)
      const parsed = yield* parseNixSigningKey(secretKey)
      const signed = yield* runWithSignature(
        parseAndSignNarinfo({
          expectedStoreHash: sampleStoreHash,
          rawText: `${sampleNarinfoBody}Sig: other-key-1:AAAA\nSig: nix-cache-api.totto2727.dev-1:STALE\n`,
          signingKey: parsed,
        }),
      )
      const sigLines = extractSigLines(signed)
      const workerSig = String.slice('Sig: '.length)(sigLines[expectedSingleStep] ?? '')
      const fingerprint = computeNarinfoFingerprint({
        narHash: sampleNarHash,
        narSize: '224',
        references: [sampleRefC, sampleRefB],
        storePath: sampleStorePath,
      })
      const valid = yield* runWithSignature(verifyNixSignature({ fingerprint, publicKey, signature: workerSig }))

      expect(publicKey).toMatch(/^nix-cache-api\.totto2727\.dev-1:[A-Za-z0-9+/]+=*$/u)
      expect(sigLines).toHaveLength(expectedTwoSigs)
      expect(sigLines[0]).toBe('Sig: other-key-1:AAAA')
      expect(fingerprint).toBe(
        `1;${sampleStorePath};${sampleNarHash};224;/nix/store/${sampleRefB},/nix/store/${sampleRefC}`,
      )
      expect(valid).toBe(true)
    }),
  )

  it.effect('validates narinfo store hash match and rejects malformed metadata', () =>
    Effect.gen(function* () {
      const normalizedInfo = yield* parseAndValidateNixCacheInfo(sampleCacheInfo)
      const badStoreDir = yield* Effect.result(parseAndValidateNixCacheInfo('StoreDir: /tmp/store\n'))
      const secretKey = yield* generateTestNixSigningKey('test-key-1')
      const parsed = yield* parseNixSigningKey(secretKey)
      const mismatchedHash = yield* Effect.result(
        runWithSignature(
          parseAndSignNarinfo({
            expectedStoreHash: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
            rawText: sampleNarinfoBody,
            signingKey: parsed,
          }),
        ),
      )

      expect(normalizedInfo).toBe(sampleCacheInfo)
      expect(Result.isFailure(badStoreDir)).toBe(true)
      expect(Result.isFailure(mismatchedHash)).toBe(true)
    }),
  )

  it.effect('validates strict nix-cache paths and rejects non-nixbase32 or traversal paths', () =>
    Effect.sync(() => {
      const validTargets = [
        Option.isSome(resolveNixCacheObjectTarget('/nix-cache-info')),
        Option.isSome(resolveNixCacheObjectTarget(`/${sampleStoreHash}.narinfo`)),
        Option.isSome(resolveNixCacheObjectTarget(`/nar/${sampleNarFilename}`)),
      ]
      const invalidTargets = [
        Option.isNone(resolveNixCacheObjectTarget('/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee.narinfo')),
        Option.isNone(resolveNixCacheObjectTarget('/nar/../evil.nar')),
        Option.isNone(resolveNixCacheObjectTarget('/nar/not-a-nar.txt')),
      ]

      expect(validTargets).toStrictEqual([true, true, true])
      expect(invalidTargets).toStrictEqual([true, true, true])
    }),
  )
})

describe('auth-proxy-nix-cache GatewayAuth boundary', () => {
  it.effect('allows /_health and denies direct fetch, unauthenticated Gateway, and wrong host', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const runtime = createNixCacheProxyRuntime()
        yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
        const secretKey = yield* generateTestNixSigningKey('nix-cache-test-1')
        const env: NixCacheProxyRuntimeEnv = {
          NIX_CACHE_BUCKET: makeMockNixCacheBucket().bucket,
          NIX_CACHE_SIGNING_KEY: secretKey,
        }
        const nextCalls: string[] = []
        const trackingNext = (forwarded: { url: string }): Effect.Effect<HttpServerResponse.HttpServerResponse> =>
          Effect.sync(() => {
            nextCalls.push(forwarded.url)
            return HttpServerResponse.text('unexpected', { status: httpStatusOk })
          })

        const health = yield* invokeRuntimeFetch(
          runtime,
          HttpClientRequest.get('https://auth-proxy-nix-cache.internal/_health'),
          env,
        )
        const directFetch = yield* invokeRuntimeFetch(
          runtime,
          HttpClientRequest.get(`https://${nixCacheHost}/nix-cache-info`),
          env,
        )
        const unauthGateway = yield* invokeGateway({
          context: makeTestGatewayContext({ host: nixCacheHost, identity: 'none' }),
          env,
          next: trackingNext,
          request: HttpClientRequest.get(`https://${nixCacheHost}/nix-cache-info`),
          runtime,
        })
        const wrongHost = yield* invokeGateway({
          context: makeTestGatewayContext({ host: 'other.totto2727.dev' }),
          env,
          next: trackingNext,
          request: HttpClientRequest.get('https://other.totto2727.dev/nix-cache-info'),
          runtime,
        })

        expect(health.status).toBe(httpStatusOk)
        expect([directFetch.status, unauthGateway.status, wrongHost.status]).toStrictEqual([
          httpStatusForbidden,
          httpStatusForbidden,
          httpStatusForbidden,
        ])
        expect(nextCalls).toHaveLength(expectedNextCallCount)
      }),
    ),
  )
})

describe('auth-proxy-nix-cache input validation', () => {
  it.effect(
    'rejects unsupported methods, query strings, malformed PUT paths, oversized NARs, and invalid signing key',
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const runtime = createNixCacheProxyRuntime()
          yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
          const secretKey = yield* generateTestNixSigningKey('nix-cache-test-1')
          const env: NixCacheProxyRuntimeEnv = {
            NIX_CACHE_BUCKET: makeMockNixCacheBucket().bucket,
            NIX_CACHE_SIGNING_KEY: secretKey,
          }

          const badMethod = yield* invokeGateway({
            context: makeGatewayContext('/nix-cache-info'),
            env,
            request: HttpClientRequest.delete(`https://${nixCacheHost}/nix-cache-info`),
            runtime,
          })
          const queryString = yield* invokeGateway({
            context: makeGatewayContext('/nix-cache-info?foo=bar'),
            env,
            request: HttpClientRequest.get(`https://${nixCacheHost}/nix-cache-info?foo=bar`),
            runtime,
          })
          const malformedPutPath = yield* invokeGateway({
            context: makeGatewayContext('/nar/evil.txt'),
            env,
            request: HttpClientRequest.put(`https://${nixCacheHost}/nar/evil.txt`).pipe(
              HttpClientRequest.bodyText('bad'),
            ),
            runtime,
          })
          const oversizedNar = yield* invokeGateway({
            context: makeGatewayContext(`/nar/${sampleNarFilename}`),
            env,
            request: HttpClientRequest.put(`https://${nixCacheHost}/nar/${sampleNarFilename}`).pipe(
              HttpClientRequest.bodyText('tiny'),
              HttpClientRequest.setHeader('content-length', `${maxNarUploadBytes + oversizedBytesStep}`),
            ),
            runtime,
          })
          const badSigningKey = yield* invokeGateway({
            context: makeGatewayContext(`/${sampleStoreHash}.narinfo`),
            env: { ...env, NIX_CACHE_SIGNING_KEY: 'invalid-secret-key' },
            request: HttpClientRequest.put(`https://${nixCacheHost}/${sampleStoreHash}.narinfo`).pipe(
              HttpClientRequest.bodyText(sampleNarinfoBody),
            ),
            runtime,
          })

          expect([
            badMethod.status,
            queryString.status,
            malformedPutPath.status,
            oversizedNar.status,
            badSigningKey.status,
          ]).toStrictEqual([
            httpStatusMethodNotAllowed,
            httpStatusBadRequest,
            httpStatusBadRequest,
            httpStatusPayloadTooLarge,
            httpStatusInternalServerError,
          ])
          expect(badMethod.headers['allow']).toBe('GET, HEAD, PUT')
          expect(badSigningKey.bodyText).not.toContain('invalid-secret-key')
        }),
      ),
  )
})

describe('auth-proxy-nix-cache R2 and Cache API reads', () => {
  it.effect('serves nix-cache-info via R2 and Cache API and hits Cache API on repeat GET', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const runtime = createNixCacheProxyRuntime()
        yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
        const secretKey = yield* generateTestNixSigningKey('nix-cache-api.totto2727.dev-1')
        const mockBucket = makeMockNixCacheBucket()
        const mockCache = makeMockCloudflareCache()
        const env: NixCacheProxyRuntimeEnv = {
          NIX_CACHE_BUCKET: mockBucket.bucket,
          NIX_CACHE_SIGNING_KEY: secretKey,
          cache: mockCache.cache,
          waitUntil: mockCache.waitUntil,
        }

        const missing = yield* invokeGateway({
          context: makeGatewayContext('/nix-cache-info'),
          env,
          request: HttpClientRequest.get(`https://${nixCacheHost}/nix-cache-info`),
          runtime,
        })
        yield* invokeGateway({
          context: makeGatewayContext('/nix-cache-info'),
          env,
          request: HttpClientRequest.put(`https://${nixCacheHost}/nix-cache-info`).pipe(
            HttpClientRequest.bodyText(sampleCacheInfo),
          ),
          runtime,
        })
        const getCountBeforeRead = mockBucket.getCount()
        const firstRead = yield* invokeGateway({
          context: makeGatewayContext('/nix-cache-info'),
          env,
          request: HttpClientRequest.get(`https://${nixCacheHost}/nix-cache-info`),
          runtime,
        })
        yield* runPromise(mockCache.flush)
        const cachedRead = yield* invokeGateway({
          context: makeGatewayContext('/nix-cache-info'),
          env,
          request: HttpClientRequest.get(`https://${nixCacheHost}/nix-cache-info`),
          runtime,
        })

        expect(missing.status).toBe(httpStatusNotFound)
        expect([firstRead.headers['content-type'], firstRead.headers['cache-control']]).toStrictEqual([
          'text/x-nix-cache-info',
          'private, max-age=60',
        ])
        expect(cachedRead.bodyText).toBe(sampleCacheInfo)
        expect(mockBucket.getCount()).toBe(getCountBeforeRead + expectedSingleStep)
        expect(mockCache.hitCount()).toBe(expectedSingleStep)
      }),
    ),
  )
})

describe('auth-proxy-nix-cache NAR range and conditionals', () => {
  it.effect('serves NAR HEAD, conditional headers (304/412), and byte Range (206/416)', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const runtime = createNixCacheProxyRuntime()
        yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
        const secretKey = yield* generateTestNixSigningKey('nix-cache-api.totto2727.dev-1')
        const env: NixCacheProxyRuntimeEnv = {
          NIX_CACHE_BUCKET: makeMockNixCacheBucket().bucket,
          NIX_CACHE_SIGNING_KEY: secretKey,
        }

        yield* invokeGateway({
          context: makeGatewayContext(`/nar/${sampleNarFilename}`),
          env,
          request: HttpClientRequest.put(`https://${nixCacheHost}/nar/${sampleNarFilename}`).pipe(
            HttpClientRequest.bodyText('0123456789abcdef'),
          ),
          runtime,
        })
        const headNar = yield* invokeGateway({
          context: makeGatewayContext(`/nar/${sampleNarFilename}`),
          env,
          request: HttpClientRequest.head(`https://${nixCacheHost}/nar/${sampleNarFilename}`),
          runtime,
        })
        const etag = headNar.headers['etag'] ?? ''
        const notModified = yield* invokeGateway({
          context: makeGatewayContext(`/nar/${sampleNarFilename}`),
          env,
          request: HttpClientRequest.get(`https://${nixCacheHost}/nar/${sampleNarFilename}`).pipe(
            HttpClientRequest.setHeader('if-none-match', etag),
          ),
          runtime,
        })
        const preconditionFailed = yield* invokeGateway({
          context: makeGatewayContext(`/nar/${sampleNarFilename}`),
          env,
          request: HttpClientRequest.get(`https://${nixCacheHost}/nar/${sampleNarFilename}`).pipe(
            HttpClientRequest.setHeader('if-match', '"wrong-etag"'),
          ),
          runtime,
        })
        const partial = yield* invokeGateway({
          context: makeGatewayContext(`/nar/${sampleNarFilename}`),
          env,
          request: HttpClientRequest.get(`https://${nixCacheHost}/nar/${sampleNarFilename}`).pipe(
            HttpClientRequest.setHeader('range', 'bytes=2-5'),
          ),
          runtime,
        })
        const badRange = yield* invokeGateway({
          context: makeGatewayContext(`/nar/${sampleNarFilename}`),
          env,
          request: HttpClientRequest.get(`https://${nixCacheHost}/nar/${sampleNarFilename}`).pipe(
            HttpClientRequest.setHeader('range', 'bytes=999-1000'),
          ),
          runtime,
        })

        expect([
          headNar.status,
          notModified.status,
          preconditionFailed.status,
          partial.status,
          badRange.status,
        ]).toStrictEqual([
          httpStatusOk,
          httpStatusNotModified,
          httpStatusPreconditionFailed,
          httpStatusPartialContent,
          httpStatusRangeNotSatisfiable,
        ])
        expect([headNar.headers['content-type'], headNar.headers['cache-control']]).toStrictEqual([
          'application/octet-stream',
          'private, max-age=31536000, immutable',
        ])
        expect([partial.headers['content-range'], partial.bodyText]).toStrictEqual(['bytes 2-5/16', '2345'])
      }),
    ),
  )
})

describe('auth-proxy-nix-cache end-to-end Nix verification', () => {
  it.effect('produces Worker-signed narinfo that verifies with real nix store verify and nix key CLI', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const runtime = createNixCacheProxyRuntime()
        yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
        const secretKey = yield* generateTestNixSigningKey('nix-cache-api.totto2727.dev-1')
        const publicKey = yield* deriveNixPublicKey(secretKey)
        const mockCache = makeMockCloudflareCache()
        const env: NixCacheProxyRuntimeEnv = {
          NIX_CACHE_BUCKET: makeMockNixCacheBucket().bucket,
          NIX_CACHE_SIGNING_KEY: secretKey,
          cache: mockCache.cache,
          waitUntil: mockCache.waitUntil,
        }

        yield* invokeGateway({
          context: makeGatewayContext('/nix-cache-info'),
          env,
          request: HttpClientRequest.put(`https://${nixCacheHost}/nix-cache-info`).pipe(
            HttpClientRequest.bodyText(sampleCacheInfo),
          ),
          runtime,
        })
        yield* invokeGateway({
          context: makeGatewayContext(`/${sampleStoreHash}.narinfo`),
          env,
          request: HttpClientRequest.put(`https://${nixCacheHost}/${sampleStoreHash}.narinfo`).pipe(
            HttpClientRequest.bodyText(sampleNarinfoBody),
          ),
          runtime,
        })
        const fetchedNarinfo = yield* invokeGateway({
          context: makeGatewayContext(`/${sampleStoreHash}.narinfo`),
          env,
          request: HttpClientRequest.get(`https://${nixCacheHost}/${sampleStoreHash}.narinfo`),
          runtime,
        })
        const verifiedByNix = yield* verifyNarinfoWithNixCli({
          cacheInfo: sampleCacheInfo,
          narinfoBody: fetchedNarinfo.bodyText,
          publicKey,
          storeHash: sampleStoreHash,
          storePath: sampleStorePath,
        })
        const nixCliPublicKey = yield* convertSecretKeyWithNixCli(secretKey)

        expect([fetchedNarinfo.status, fetchedNarinfo.headers['content-type']]).toStrictEqual([
          httpStatusOk,
          'text/x-nix-narinfo',
        ])
        expect(verifiedByNix).toBe(true)
        expect(nixCliPublicKey).toBe(publicKey)
      }),
    ),
  )
})
