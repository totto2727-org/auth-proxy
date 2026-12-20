import { Context, Effect, Layer, Predicate, Redacted } from 'effect'
import { SecureRandom, Signature } from 'effect/crypto'
import { HttpEffect, HttpRouter } from 'effect/http'

import { GatewayAuthDeny } from '#src/gateway-auth.ts'
import { createGatewayRuntime } from '#src/gateway-middleware.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { makeNixCacheResponseCache, NixCacheBindings, noopNixCacheResponseCache } from '#src/nix-cache-bindings.ts'
import type {
  CloudflareCacheAdapter,
  CreateFixedLengthStream,
  NixCacheBucketClient,
  NixCacheResponseCacheShape,
} from '#src/nix-cache-bindings.ts'
import { nixCacheRoutes } from '#src/nix-cache-proxy.ts'
import { authProxyRouterConfig, dispatchWithRouter, makeHostProxyRouter } from '#src/router.ts'
import type { HostProxyRouterShape } from '#src/router.ts'

export interface NixCacheProxyRuntimeEnv {
  NIX_CACHE_BUCKET: NixCacheBucketClient
  NIX_CACHE_SIGNING_KEY: string
  cache?: CloudflareCacheAdapter | undefined
  createFixedLengthStream?: CreateFixedLengthStream | undefined
  waitUntil?: ((promise: Promise<unknown>) => void) | undefined
}

type NixCacheRequestServices = NixCacheBindings | Signature.Signature

export class NixCacheProxyRouter extends Context.Service<
  NixCacheProxyRouter,
  HostProxyRouterShape<NixCacheRequestServices>
>()('auth-proxy/NixCacheProxyRouter') {}

export const NixCacheProxyRouterLive: Layer.Layer<NixCacheProxyRouter> = Layer.effect(
  NixCacheProxyRouter,
  Effect.gen(function* () {
    const nixCacheHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(nixCacheRoutes))

    return yield* makeHostProxyRouter<NixCacheRequestServices>({
      'nix-cache-api.totto2727.dev': nixCacheHandler,
    })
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

export const createNixCacheProxyRuntime = (): AuthProxyRuntime<NixCacheProxyRuntimeEnv> => {
  const staticAppLayer = NixCacheProxyRouterLive.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root defaults GatewayAuth to deny for direct fetch.
    Layer.provideMerge(GatewayAuthDeny),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides WebCrypto Signature for Ed25519 narinfo signing.
    Layer.provideMerge(Signature.layerWebCrypto),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides WebCrypto SecureRandom required by Signature.layerWebCrypto.
    Layer.provideMerge(SecureRandom.layerWebCrypto),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides strict HttpRouter.RouterConfig.
    Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
  )

  return createGatewayRuntime(HttpEffect.toWebHandlerLayer(dispatchNixCacheProxyRequest, staticAppLayer), (env) =>
    Context.make(NixCacheBindings, {
      bucket: env.NIX_CACHE_BUCKET,
      createFixedLengthStream: env.createFixedLengthStream,
      responseCache: resolveResponseCache(env),
      signingKey: Redacted.make(env.NIX_CACHE_SIGNING_KEY),
    }),
  )
}
