import type { GatewayMiddlewareContext } from '@cloudflare/zt-types'
import { describe, expect, it } from '@effect/vitest'
import { Effect, Stream } from 'effect'
import { HttpClientRequest } from 'effect/http'

import { invokeGateway, makeTestGatewayContext, runPromise } from '#tests/gateway-boundary.ts'
import {
  generateTestNixSigningKey,
  makeMockFixedLengthStreamTracker,
  makeMockNixCacheBucket,
  verifyNarinfoWithNixCli,
} from '#tests/nix-cache-harness.ts'

import { httpStatusBadGateway, httpStatusOk } from './http-status.ts'
import { deriveNixPublicKey } from './nix-cache-signing.ts'
import { createNixCacheProxyRuntime } from './workers/nix-cache-runtime.ts'
import type { NixCacheProxyRuntimeEnv } from './workers/nix-cache-runtime.ts'

const nixCacheHost = 'nix-cache-api.totto2727.dev'
const sampleStoreHash = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
const sampleNarFilename = '0zl4kkyb294xx5rlr445svgb0mmpqzdms37qcifqkr21x506ligs.nar.xz'
const sampleNarHash = 'sha256:0bmf79v1g610k6cbz9r5vriraj64k58fd4p9d9fnnapq1wnfwam6'
const sampleStorePath = `/nix/store/${sampleStoreHash}-example-pkg`
const sampleCacheInfo = 'StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n'
const mismatchedContentLength = 100
const textEncoder = new TextEncoder()

const sampleEmptyRefsNarinfoBody = [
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

const makeGatewayContext = (pathname: string): GatewayMiddlewareContext =>
  makeTestGatewayContext({
    host: nixCacheHost,
    uri: `https://${nixCacheHost}${pathname}`,
  })

describe('auth-proxy-nix-cache R2 streaming NAR uploads', () => {
  it.effect(
    'streams known-length PUT via FixedLengthStream, supports chunked fallback and 0-byte uploads, and rejects length mismatch',
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const runtime = createNixCacheProxyRuntime()
          yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
          const secretKey = yield* generateTestNixSigningKey('nix-cache-api.totto2727.dev-1')
          const strictBucket = makeMockNixCacheBucket({ requireKnownLengthStream: true })
          const fixedTracker = makeMockFixedLengthStreamTracker()
          const env: NixCacheProxyRuntimeEnv = {
            NIX_CACHE_BUCKET: strictBucket.bucket,
            NIX_CACHE_SIGNING_KEY: secretKey,
            createFixedLengthStream: fixedTracker.createFixedLengthStream,
          }

          const fixedBody = 'fixed-length-nar-bytes'
          const fixedPut = yield* invokeGateway({
            context: makeGatewayContext(`/nar/${sampleNarFilename}`),
            env,
            request: HttpClientRequest.put(`https://${nixCacheHost}/nar/${sampleNarFilename}`).pipe(
              HttpClientRequest.bodyText(fixedBody),
            ),
            runtime,
          })
          const fixedGet = yield* invokeGateway({
            context: makeGatewayContext(`/nar/${sampleNarFilename}`),
            env,
            request: HttpClientRequest.get(`https://${nixCacheHost}/nar/${sampleNarFilename}`),
            runtime,
          })

          const chunkedBody = 'chunked-nar-body-bytes'
          const chunkedBytes = textEncoder.encode(chunkedBody)
          const chunkedStream = Stream.make(chunkedBytes)
          const chunkedPut = yield* invokeGateway({
            context: makeGatewayContext(`/nar/${sampleNarFilename}`),
            env,
            request: HttpClientRequest.put(`https://${nixCacheHost}/nar/${sampleNarFilename}`).pipe(
              HttpClientRequest.bodyStream(chunkedStream),
            ),
            runtime,
          })
          const chunkedGet = yield* invokeGateway({
            context: makeGatewayContext(`/nar/${sampleNarFilename}`),
            env,
            request: HttpClientRequest.get(`https://${nixCacheHost}/nar/${sampleNarFilename}`),
            runtime,
          })

          const emptyPut = yield* invokeGateway({
            context: makeGatewayContext(`/nar/${sampleNarFilename}`),
            env,
            request: HttpClientRequest.put(`https://${nixCacheHost}/nar/${sampleNarFilename}`).pipe(
              HttpClientRequest.bodyText(''),
            ),
            runtime,
          })
          const mismatchPut = yield* invokeGateway({
            context: makeGatewayContext(`/nar/${sampleNarFilename}`),
            env,
            request: HttpClientRequest.put(`https://${nixCacheHost}/nar/${sampleNarFilename}`).pipe(
              HttpClientRequest.bodyText('short'),
              HttpClientRequest.setHeader('content-length', `${mismatchedContentLength}`),
            ),
            runtime,
          })

          expect([fixedPut.status, chunkedPut.status, emptyPut.status, mismatchPut.status]).toStrictEqual([
            httpStatusOk,
            httpStatusOk,
            httpStatusOk,
            httpStatusBadGateway,
          ])
          expect([fixedGet.bodyText, chunkedGet.bodyText]).toStrictEqual([fixedBody, chunkedBody])
          expect(fixedTracker.createdLengths()).toStrictEqual([fixedBody.length, mismatchedContentLength])
        }),
      ),
  )
})

describe('auth-proxy-nix-cache empty References narinfo regression', () => {
  it.effect('preserves trailing space on empty References so real nix path-info and nix store verify pass', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const runtime = createNixCacheProxyRuntime()
        yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
        const secretKey = yield* generateTestNixSigningKey('nix-cache-api.totto2727.dev-1')
        const publicKey = yield* deriveNixPublicKey(secretKey)
        const env: NixCacheProxyRuntimeEnv = {
          NIX_CACHE_BUCKET: makeMockNixCacheBucket().bucket,
          NIX_CACHE_SIGNING_KEY: secretKey,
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
            HttpClientRequest.bodyText(sampleEmptyRefsNarinfoBody),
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

        expect(fetchedNarinfo.status).toBe(httpStatusOk)
        expect(fetchedNarinfo.bodyText).toContain('References: \n')
        expect(verifiedByNix).toBe(true)
      }),
    ),
  )
})
