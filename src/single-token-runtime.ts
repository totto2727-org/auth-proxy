import { Context, Layer } from 'effect'
import { FetchHttpClient, HttpEffect, HttpRouter } from 'effect/http'

import { makeUpstreamBearerToken, UpstreamBearerToken } from './config.ts'
import { GatewayAuthDeny } from './gateway-auth.ts'
import { createGatewayRuntime, UpstreamTransportFromGatewayNext } from './gateway-middleware.ts'
import type { AuthProxyRuntime } from './gateway-middleware.ts'
import { authProxyRouterConfig, dispatchWithRouter } from './router.ts'
import type { HostProxyRouterShape } from './router.ts'
import type { UpstreamTransport } from './upstream.ts'

export type SingleTokenProxyRouteServices = UpstreamBearerToken | UpstreamTransport

export class SingleTokenProxyRouter extends Context.Service<
  SingleTokenProxyRouter,
  HostProxyRouterShape<SingleTokenProxyRouteServices>
>()('auth-proxy/SingleTokenProxyRouter') {}

export const dispatchSingleTokenProxyRequest = dispatchWithRouter(SingleTokenProxyRouter)

export const createSingleTokenProxyRuntime = <Env>(
  routerLayer: Layer.Layer<SingleTokenProxyRouter>,
  selectToken: (env: Env) => string | undefined,
  label: string,
): AuthProxyRuntime<Env> => {
  const staticAppLayer = routerLayer.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root defaults GatewayAuth to deny for direct fetch.
    Layer.provideMerge(GatewayAuthDeny),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root wires UpstreamTransportFromGatewayNext (fails closed without GatewayNextFetch).
    Layer.provideMerge(UpstreamTransportFromGatewayNext),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides FetchHttpClient for Gateway next() transport.
    Layer.provideMerge(FetchHttpClient.layer),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides strict HttpRouter.RouterConfig.
    Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
  )

  return createGatewayRuntime(HttpEffect.toWebHandlerLayer(dispatchSingleTokenProxyRequest, staticAppLayer), (env) =>
    Context.make(UpstreamBearerToken, makeUpstreamBearerToken(selectToken(env), label)),
  )
}
