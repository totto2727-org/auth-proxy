import { Context, Effect, Layer, Predicate, Redacted, String } from 'effect'
import { SecureRandom, Signature } from 'effect/crypto'
import {
  FetchHttpClient,
  HttpEffect,
  HttpMiddleware,
  HttpRouter,
  HttpServerRequest,
  HttpServerResponse,
} from 'effect/http'

import {
  NixCacheFetchAuth,
  nixCacheFetchAuthDeny,
  NixCacheFetchAuthLive,
  requireNixCacheFetchAuthMiddleware,
} from '#src/access-jwt.ts'
import {
  GatewayAuth,
  GatewayAuthDeny,
  makeGatewayAuthFromContext,
  requireGatewayAuthMiddleware,
} from '#src/gateway-auth.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { httpStatusOk } from '#src/http-status.ts'
import { makeNixCacheAccessConfig, NixCacheAccessConfig } from '#src/nix-cache-access-config.ts'
import { makeNixCacheResponseCache, NixCacheBindings, noopNixCacheResponseCache } from '#src/nix-cache-bindings.ts'
import type {
  CloudflareCacheAdapter,
  CreateFixedLengthStream,
  NixCacheBucketClient,
  NixCacheResponseCacheShape,
} from '#src/nix-cache-bindings.ts'
import { nixCacheReadOnlyRoutes, nixCacheRoutes } from '#src/nix-cache-proxy.ts'
import { catchProxyRouteErrorsMiddleware, makeDomainProxyError } from '#src/proxy.ts'
import type { DomainProxyError } from '#src/proxy.ts'
import { authProxyRouterConfig, dispatchWithRouter } from '#src/router.ts'
import type { HostProxyRouterShape } from '#src/router.ts'

export const nixCacheGatewayHost = 'nix-cache-api.totto2727.dev'
export const nixCacheDirectFetchHost = 'nix-cache-ci.totto2727.dev'
export const nixCacheDirectFetchReadHost = 'nix-cache-ci-read.totto2727.dev'

export interface NixCacheProxyRuntimeEnv {
  CF_ACCESS_AUD?: string | undefined
  CF_ACCESS_READ_AUD?: string | undefined
  CF_ACCESS_TEAM_DOMAIN?: string | undefined
  NIX_CACHE_BUCKET: NixCacheBucketClient
  NIX_CACHE_SIGNING_KEY: string
  cache?: CloudflareCacheAdapter | undefined
  createFixedLengthStream?: CreateFixedLengthStream | undefined
  waitUntil?: ((promise: Promise<unknown>) => void) | undefined
}

export type NixCacheRequestServices = NixCacheAccessConfig | NixCacheBindings | NixCacheFetchAuth | Signature.Signature

export class NixCacheProxyRouter extends Context.Service<
  NixCacheProxyRouter,
  HostProxyRouterShape<NixCacheRequestServices>
>()('auth-proxy/NixCacheProxyRouter') {}

const workerDirectRoutes = [
  HttpRouter.route(
    'GET',
    '/_health',
    HttpServerResponse.text('ok', {
      headers: { 'cache-control': 'no-store' },
      status: httpStatusOk,
    }),
  ),
]

const requireNixCacheReadOnlyMethodMiddleware = (): (<E, R>(
  app: Effect.Effect<HttpServerResponse.HttpServerResponse, E, R | HttpServerRequest.HttpServerRequest>,
) => Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  E | DomainProxyError,
  R | HttpServerRequest.HttpServerRequest
>) =>
  HttpMiddleware.make((app) =>
    Effect.gen(function* () {
      const request = yield* HttpServerRequest.HttpServerRequest
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        return yield* Effect.fail(
          makeDomainProxyError.ProxyForbidden({
            reason: 'Read-only cache host allows only GET and HEAD methods',
          }),
        )
      }
      return yield* app
    }),
  )

export const NixCacheProxyRouterLive: Layer.Layer<NixCacheProxyRouter> = Layer.effect(
  NixCacheProxyRouter,
  Effect.gen(function* () {
    const nixCacheHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(nixCacheRoutes))
    const nixCacheReadOnlyHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(nixCacheReadOnlyRoutes))
    const workerDirectHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(workerDirectRoutes))

    return {
      dispatch: (targetUrl) => {
        const hostname = String.toLowerCase(targetUrl.hostname)
        if (hostname === nixCacheGatewayHost) {
          return nixCacheHandler.pipe(
            requireGatewayAuthMiddleware(targetUrl.hostname),
            catchProxyRouteErrorsMiddleware(
              (request, url) => `Request ${request.method} ${url.pathname} is not allowed for host ${url.hostname}`,
              targetUrl,
            ),
          )
        }
        if (hostname === nixCacheDirectFetchHost) {
          return nixCacheHandler.pipe(
            requireNixCacheFetchAuthMiddleware('readWrite'),
            catchProxyRouteErrorsMiddleware(
              (request, url) => `Request ${request.method} ${url.pathname} is not allowed for host ${url.hostname}`,
              targetUrl,
            ),
          )
        }
        if (hostname === nixCacheDirectFetchReadHost) {
          return nixCacheReadOnlyHandler.pipe(
            requireNixCacheReadOnlyMethodMiddleware(),
            requireNixCacheFetchAuthMiddleware('readOnly'),
            catchProxyRouteErrorsMiddleware(
              (request, url) => `Request ${request.method} ${url.pathname} is not allowed for host ${url.hostname}`,
              targetUrl,
            ),
          )
        }
        return workerDirectHandler.pipe(
          catchProxyRouteErrorsMiddleware((_request, url) => `No proxy policy matched host ${url.hostname}`, targetUrl),
        )
      },
    }
  }),
)

export const dispatchNixCacheProxyRequest = dispatchWithRouter(NixCacheProxyRouter)

const resolveResponseCache = (env: NixCacheProxyRuntimeEnv): NixCacheResponseCacheShape => {
  if (Predicate.isNullish(env.cache)) {
    return noopNixCacheResponseCache
  }
  return makeNixCacheResponseCache({
    cache: env.cache,
    waitUntil:
      env.waitUntil ??
      ((promise) => {
        void promise
      }),
  })
}

export const buildNixCacheEnvContext = (
  env: NixCacheProxyRuntimeEnv,
): Context.Context<NixCacheAccessConfig | NixCacheBindings> =>
  Context.make(NixCacheBindings, {
    bucket: env.NIX_CACHE_BUCKET,
    createFixedLengthStream: env.createFixedLengthStream,
    responseCache: resolveResponseCache(env),
    signingKey: Redacted.make(env.NIX_CACHE_SIGNING_KEY),
  }).pipe(
    Context.add(
      NixCacheAccessConfig,
      makeNixCacheAccessConfig({
        CF_ACCESS_AUD: env.CF_ACCESS_AUD,
        CF_ACCESS_READ_AUD: env.CF_ACCESS_READ_AUD,
        CF_ACCESS_TEAM_DOMAIN: env.CF_ACCESS_TEAM_DOMAIN,
      }),
    ),
  )

export const createNixCacheProxyRuntime = (): AuthProxyRuntime<NixCacheProxyRuntimeEnv> => {
  const staticAppLayer = NixCacheProxyRouterLive.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root defaults GatewayAuth to deny for direct fetch.
    Layer.provideMerge(GatewayAuthDeny),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root wires Cloudflare Access JWT auth for direct fetch.
    Layer.provideMerge(NixCacheFetchAuthLive),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides FetchHttpClient for Cloudflare Access JWKS fetches.
    Layer.provideMerge(FetchHttpClient.layer),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides WebCrypto Signature for Ed25519 narinfo signing.
    Layer.provideMerge(Signature.layerWebCrypto),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides WebCrypto SecureRandom required by Signature.layerWebCrypto.
    Layer.provideMerge(SecureRandom.layerWebCrypto),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides strict HttpRouter.RouterConfig.
    Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
  )

  const webHandler = HttpEffect.toWebHandlerLayer(dispatchNixCacheProxyRequest, staticAppLayer)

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
