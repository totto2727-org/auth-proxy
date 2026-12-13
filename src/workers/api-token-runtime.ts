import { Context, Effect, Layer } from 'effect'
import { FetchHttpClient, HttpEffect, HttpRouter } from 'effect/http'

import { cloudflareBrowserRoutes, context7Routes, monidRoutes, projektorRoutes } from '#src/api-token-proxy.ts'
import { configProviderLayerFromApiTokenEnv } from '#src/config.ts'
import type { ApiTokenConfigEnv } from '#src/config.ts'
import { createGatewayRuntime } from '#src/gateway-middleware.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { authProxyRouterConfig, dispatchWithRouter, makeHostProxyRouter } from '#src/router.ts'
import type { HostProxyRouterShape } from '#src/router.ts'
import { UpstreamTransportFromHttpClient } from '#src/upstream.ts'
import type { UpstreamTransport } from '#src/upstream.ts'

export class ApiTokenProxyRouter extends Context.Service<
  ApiTokenProxyRouter,
  HostProxyRouterShape<UpstreamTransport>
>()('auth-proxy/ApiTokenProxyRouter') {}

export const ApiTokenProxyRouterLive: Layer.Layer<ApiTokenProxyRouter> = Layer.effect(
  ApiTokenProxyRouter,
  Effect.gen(function* () {
    const cloudflareHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(cloudflareBrowserRoutes))
    const context7Handler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(context7Routes))
    const monidHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(monidRoutes))
    const projektorHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(projektorRoutes))

    return yield* makeHostProxyRouter<UpstreamTransport>({
      'api.cloudflare.com': cloudflareHandler,
      'api.monid.ai': monidHandler,
      'context7.com': context7Handler,
      'mcp.context7.com': context7Handler,
      'projektor-api.totto2727.dev': projektorHandler,
    })
  }),
)

export const dispatchApiTokenProxyRequest = dispatchWithRouter(ApiTokenProxyRouter)

export const createApiTokenProxyRuntime = (env: ApiTokenConfigEnv): AuthProxyRuntime => {
  const appLayer = ApiTokenProxyRouterLive.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides UpstreamTransportFromHttpClient.
    Layer.provideMerge(UpstreamTransportFromHttpClient),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides FetchHttpClient.
    Layer.provideMerge(FetchHttpClient.layer),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides strict HttpRouter.RouterConfig.
    Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides API token Worker env ConfigProvider.
    Layer.provideMerge(configProviderLayerFromApiTokenEnv(env)),
  )

  return createGatewayRuntime(HttpEffect.toWebHandlerLayer(dispatchApiTokenProxyRequest, appLayer))
}
