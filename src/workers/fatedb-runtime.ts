import { Context, Effect, Layer } from 'effect'
import { HttpEffect, HttpRouter } from 'effect/http'

import { fatedbRoutes, makeFateDbBindingLayer } from '#src/fatedb-proxy.ts'
import type { FateDbBinding, FateDbFetcher } from '#src/fatedb-proxy.ts'
import { GatewayAuthDeny } from '#src/gateway-auth.ts'
import type { GatewayAuth } from '#src/gateway-auth.ts'
import { createGatewayRuntime } from '#src/gateway-middleware.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { authProxyRouterConfig, dispatchWithRouter, makeHostProxyRouter } from '#src/router.ts'
import type { HostProxyRouterShape } from '#src/router.ts'

export type FateDbProxyRouteServices = FateDbBinding | GatewayAuth

export interface FateDbProxyRuntimeEnv {
  FATEDB?: FateDbFetcher | undefined
}

export class FateDbProxyRouter extends Context.Service<
  FateDbProxyRouter,
  HostProxyRouterShape<FateDbProxyRouteServices>
>()('auth-proxy/FateDbProxyRouter') {}

export const FateDbProxyRouterLive: Layer.Layer<FateDbProxyRouter> = Layer.effect(
  FateDbProxyRouter,
  Effect.gen(function* () {
    const fatedbHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(fatedbRoutes))

    return yield* makeHostProxyRouter<FateDbProxyRouteServices>({
      'fatedb-api.totto2727.dev': fatedbHandler,
    })
  }),
)

export const dispatchFateDbProxyRequest = dispatchWithRouter(FateDbProxyRouter)

export const createFateDbProxyRuntime = (env: FateDbProxyRuntimeEnv): AuthProxyRuntime => {
  const appLayer = FateDbProxyRouterLive.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides FateDbBinding from Worker env.
    Layer.provideMerge(makeFateDbBindingLayer(env.FATEDB)),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root defaults GatewayAuth to deny for direct fetch.
    Layer.provideMerge(GatewayAuthDeny),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides strict HttpRouter.RouterConfig.
    Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
  )

  return createGatewayRuntime(HttpEffect.toWebHandlerLayer(dispatchFateDbProxyRequest, appLayer))
}
