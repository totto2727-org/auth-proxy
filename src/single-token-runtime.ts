import { Context, Layer } from 'effect'
import { FetchHttpClient, HttpEffect, HttpRouter } from 'effect/http'

import type { UpstreamBearerToken } from './config.ts'
import { createGatewayRuntime } from './gateway-middleware.ts'
import type { AuthProxyRuntime } from './gateway-middleware.ts'
import { authProxyRouterConfig, dispatchWithRouter } from './router.ts'
import type { HostProxyRouterShape } from './router.ts'
import { UpstreamTransportFromHttpClient } from './upstream.ts'
import type { UpstreamTransport } from './upstream.ts'

export type SingleTokenProxyRouteServices = UpstreamBearerToken | UpstreamTransport

export class SingleTokenProxyRouter extends Context.Service<
  SingleTokenProxyRouter,
  HostProxyRouterShape<SingleTokenProxyRouteServices>
>()('auth-proxy/SingleTokenProxyRouter') {}

export const dispatchSingleTokenProxyRequest = dispatchWithRouter(SingleTokenProxyRouter)

export const createSingleTokenProxyRuntime = (
  routerLayer: Layer.Layer<SingleTokenProxyRouter>,
  bearerTokenLayer: Layer.Layer<UpstreamBearerToken>,
): AuthProxyRuntime => {
  const appLayer = routerLayer.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides UpstreamTransportFromHttpClient.
    Layer.provideMerge(UpstreamTransportFromHttpClient),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides FetchHttpClient.
    Layer.provideMerge(FetchHttpClient.layer),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides strict HttpRouter.RouterConfig.
    Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides typed UpstreamBearerToken.
    Layer.provideMerge(bearerTokenLayer),
  )

  return createGatewayRuntime(HttpEffect.toWebHandlerLayer(dispatchSingleTokenProxyRequest, appLayer))
}
