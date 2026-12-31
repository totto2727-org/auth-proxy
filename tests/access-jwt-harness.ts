import { Context, Effect, Layer, Ref } from 'effect'
import { Digest, KeyFormat, SecureRandom, Signature } from 'effect/crypto'
import { Base64Url } from 'effect/encoding'
import { HttpClient, HttpClientRequest, HttpEffect, HttpRouter, HttpServerResponse } from 'effect/http'

import { NixCacheFetchAuth, nixCacheFetchAuthDeny, NixCacheFetchAuthLive } from '#src/access-jwt.ts'
import { GatewayAuth, GatewayAuthDeny, makeGatewayAuthFromContext } from '#src/gateway-auth.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { httpStatusOk, httpStatusServiceUnavailable } from '#src/http-status.ts'
import { authProxyRouterConfig } from '#src/router.ts'
import {
  buildNixCacheEnvContext,
  dispatchNixCacheProxyRequest,
  NixCacheProxyRouterLive,
} from '#src/workers/nix-cache-runtime.ts'
import type { NixCacheProxyRuntimeEnv } from '#src/workers/nix-cache-runtime.ts'

import { makeMockClientResponse } from './gateway-boundary.ts'
import { runWithSignature } from './nix-cache-harness.ts'

const rsaModulusLength = 2048
const lifetimeSeconds = 300
const countStep = 1
const textEncoder = new TextEncoder()
const testRsaAlgorithm = Signature.rsaPkcs1v15({ hash: Digest.sha256, modulusLength: rsaModulusLength })

export const testAccessTeamDomain = 'totto2727.cloudflareaccess.com'
export const testAccessAud = 'test-access-aud-tag-1234567890'
export const testAccessReadAud = 'test-access-read-aud-tag-0987654321'
export const testServiceTokenCn = 'ci-nix-cache-uploader'

export interface TestAccessJwk {
  alg: 'RS256'
  e: string
  kid: string
  kty: 'RSA'
  n: string
  use: 'sig'
}

export interface TestRsaKeyPair {
  jwk: TestAccessJwk
  kid: string
  privateKey: Signature.PrivateKey<Signature.RsaPkcs1v15>
}

export const generateTestRsaKeyPair = (kid: string): Effect.Effect<TestRsaKeyPair> =>
  runWithSignature(
    Effect.gen(function* () {
      const signatureService = yield* Signature.Signature
      const { privateKey, publicKey } = yield* signatureService.generateKeyPair(testRsaAlgorithm)
      const exported = yield* KeyFormat.encode(KeyFormat.jwk, publicKey)
      const jwk: TestAccessJwk = {
        alg: 'RS256',
        e: exported.e ?? '',
        kid,
        kty: 'RSA',
        n: exported.n ?? '',
        use: 'sig',
      }
      return { jwk, kid, privateKey }
    }),
  ).pipe(Effect.orDie)

export interface SignAccessJwtInput {
  headerOverrides?: Record<string, unknown> | undefined
  keyPair: TestRsaKeyPair
  nowSeconds: number
  payloadOverrides?: Record<string, unknown> | undefined
}

export const signAccessJwt = ({
  headerOverrides,
  keyPair,
  nowSeconds,
  payloadOverrides,
}: SignAccessJwtInput): Effect.Effect<string> =>
  runWithSignature(
    Effect.gen(function* () {
      const signatureService = yield* Signature.Signature
      const header = {
        alg: 'RS256',
        kid: keyPair.kid,
        typ: 'JWT',
        ...headerOverrides,
      }
      const payload = {
        aud: [testAccessAud],
        common_name: testServiceTokenCn,
        exp: nowSeconds + lifetimeSeconds,
        iat: nowSeconds,
        iss: `https://${testAccessTeamDomain}`,
        sub: '',
        type: 'app',
        ...payloadOverrides,
      }
      const headerSegment = Base64Url.encode(JSON.stringify(header))
      const payloadSegment = Base64Url.encode(JSON.stringify(payload))
      const signingInput = `${headerSegment}.${payloadSegment}`
      const signatureBytes = yield* signatureService.sign(keyPair.privateKey, textEncoder.encode(signingInput))
      return `${signingInput}.${Base64Url.encode(signatureBytes)}`
    }),
  ).pipe(Effect.orDie)

export const makeTestNixCacheRuntime = (
  mockHttpClient: HttpClient.HttpClient,
): AuthProxyRuntime<NixCacheProxyRuntimeEnv> => {
  const testAppLayer = NixCacheProxyRouterLive.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Test composition root defaults GatewayAuth to deny for direct fetch.
    Layer.provideMerge(GatewayAuthDeny),
    // oxlint-disable-next-line rules/no-effect-provide -- Test composition root wires NixCacheFetchAuthLive with mock HttpClient.
    Layer.provideMerge(NixCacheFetchAuthLive),
    // oxlint-disable-next-line rules/no-effect-provide -- Test composition root injects mock JWKS HttpClient.
    Layer.provideMerge(Layer.succeed(HttpClient.HttpClient, mockHttpClient)),
    // oxlint-disable-next-line rules/no-effect-provide -- Test composition root provides WebCrypto Signature.
    Layer.provideMerge(Signature.layerWebCrypto),
    // oxlint-disable-next-line rules/no-effect-provide -- Test composition root provides WebCrypto SecureRandom.
    Layer.provideMerge(SecureRandom.layerWebCrypto),
    // oxlint-disable-next-line rules/no-effect-provide -- Test composition root provides strict HttpRouter.RouterConfig.
    Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
  )

  const webHandler = HttpEffect.toWebHandlerLayer(dispatchNixCacheProxyRequest, testAppLayer)

  return {
    dispose: webHandler.dispose,
    handleFetch: async (request, env) => {
      const response = await webHandler.handler(request, buildNixCacheEnvContext(env))
      return response
    },
    handleGateway: async ({ context, env, request }) => {
      const requestContext = buildNixCacheEnvContext(env).pipe(
        Context.add(GatewayAuth, makeGatewayAuthFromContext(context)),
        Context.add(NixCacheFetchAuth, nixCacheFetchAuthDeny),
      )
      const response = await webHandler.handler(request, requestContext)
      return response
    },
  }
}

export const makeJwksHttpClient = (
  keysRef: Ref.Ref<TestAccessJwk[]>,
  fetchCountRef: Ref.Ref<number>,
  failModeRef?: Ref.Ref<boolean>,
): HttpClient.HttpClient =>
  HttpClient.make((request) =>
    Effect.gen(function* () {
      yield* Ref.update(fetchCountRef, (count) => count + countStep)
      const shouldFail = failModeRef ? yield* Ref.get(failModeRef) : false
      if (shouldFail) {
        return makeMockClientResponse(
          request,
          HttpServerResponse.text('jwks unavailable', { status: httpStatusServiceUnavailable }),
        )
      }
      const keys = yield* Ref.get(keysRef)
      return makeMockClientResponse(
        request,
        HttpServerResponse.text(JSON.stringify({ keys }), {
          contentType: 'application/json',
          status: httpStatusOk,
        }),
      )
    }),
  )

export const withAccessJwt = (
  request: HttpClientRequest.HttpClientRequest,
  jwt: string,
): HttpClientRequest.HttpClientRequest => HttpClientRequest.setHeader('cf-access-jwt-assertion', jwt)(request)
