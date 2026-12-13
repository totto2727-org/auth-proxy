import { Context, Layer } from 'effect'
import { FetchHttpClient, HttpEffect, HttpRouter } from 'effect/http'

import { createGatewayRuntime } from './gateway-middleware.ts'
import type { AuthProxyRuntime } from './gateway-middleware.ts'
import { authProxyRouterConfig, dispatchWithRouter } from './router.ts'
import type { HostProxyRouterShape } from './router.ts'
import { UpstreamTransportFromHttpClient } from './upstream.ts'
import type { UpstreamTransport } from './upstream.ts'

export class SingleTokenProxyRouter extends Context.Service<
  SingleTokenProxyRouter,
  HostProxyRouterShape<UpstreamTransport>
>()('auth-proxy/SingleTokenProxyRouter') {}

export const dispatchSingleTokenProxyRequest = dispatchWithRouter(SingleTokenProxyRouter)

export const createSingleTokenProxyRuntime = (
  routerLayer: Layer.Layer<SingleTokenProxyRouter>,
  configProviderLayer: Layer.Layer<never>,
): AuthProxyRuntime => {
  const appLayer = routerLayer.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides UpstreamTransportFromHttpClient.
    Layer.provideMerge(UpstreamTransportFromHttpClient),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides FetchHttpClient.
    Layer.provideMerge(FetchHttpClient.layer),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides strict HttpRouter.RouterConfig.
    Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides single-secret Worker env ConfigProvider.
    Layer.provideMerge(configProviderLayer),
  )

  return createGatewayRuntime(HttpEffect.toWebHandlerLayer(dispatchSingleTokenProxyRequest, appLayer))
}
