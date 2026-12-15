import { Context, Effect, Layer } from 'effect'
import { FetchHttpClient, HttpEffect, HttpRouter } from 'effect/http'
import type { HttpClient } from 'effect/http'

import { fatedbRoutes, makeFateDbFetch } from '#src/fatedb-proxy.ts'
import type { FateDbFetcher } from '#src/fatedb-proxy.ts'
import { GatewayAuthDeny } from '#src/gateway-auth.ts'
import { createGatewayRuntime } from '#src/gateway-middleware.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { authProxyRouterConfig, dispatchWithRouter, makeHostProxyRouter } from '#src/router.ts'
import type { HostProxyRouterShape } from '#src/router.ts'

export interface FateDbProxyRuntimeEnv {
  FATEDB: FateDbFetcher
}

export class FateDbProxyRouter extends Context.Service<
  FateDbProxyRouter,
  HostProxyRouterShape<HttpClient.HttpClient>
>()('auth-proxy/FateDbProxyRouter') {}

export const FateDbProxyRouterLive: Layer.Layer<FateDbProxyRouter> = Layer.effect(
  FateDbProxyRouter,
  Effect.gen(function* () {
    const fatedbHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(fatedbRoutes))

    return yield* makeHostProxyRouter<HttpClient.HttpClient>({
      'fatedb-api.totto2727.dev': fatedbHandler,
    })
  }),
)

export const dispatchFateDbProxyRequest = dispatchWithRouter(FateDbProxyRouter)

export const createFateDbProxyRuntime = (): AuthProxyRuntime<FateDbProxyRuntimeEnv> => {
  const staticAppLayer = FateDbProxyRouterLive.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root defaults GatewayAuth to deny for direct fetch.
    Layer.provideMerge(GatewayAuthDeny),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides FetchHttpClient for per-request FATEDB Service Binding fetch.
    Layer.provideMerge(FetchHttpClient.layer),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides strict HttpRouter.RouterConfig.
    Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
  )

  return createGatewayRuntime(HttpEffect.toWebHandlerLayer(dispatchFateDbProxyRequest, staticAppLayer), (env) =>
    Context.make(FetchHttpClient.Fetch, makeFateDbFetch(env.FATEDB)),
  )
}
