import { Effect, Layer } from 'effect'
import { HttpRouter } from 'effect/http'

import { injectBearerToken } from '#src/api-token-proxy.ts'
import { makeUpstreamBearerTokenLayer } from '#src/config.ts'
import type { Context7ConfigEnv } from '#src/config.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { makeHostProxyRouter } from '#src/router.ts'
import { createSingleTokenProxyRuntime, SingleTokenProxyRouter } from '#src/single-token-runtime.ts'
import type { SingleTokenProxyRouteServices } from '#src/single-token-runtime.ts'

export const context7Routes = [HttpRouter.route('*', '/*', injectBearerToken)]

export const Context7ProxyRouterLive: Layer.Layer<SingleTokenProxyRouter> = Layer.effect(
  SingleTokenProxyRouter,
  Effect.gen(function* () {
    const context7Handler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(context7Routes))

    return yield* makeHostProxyRouter<SingleTokenProxyRouteServices>({
      'context7.com': context7Handler,
      'mcp.context7.com': context7Handler,
    })
  }),
)

export const createContext7ProxyRuntime = (env: Context7ConfigEnv): AuthProxyRuntime =>
  createSingleTokenProxyRuntime(
    Context7ProxyRouterLive,
    makeUpstreamBearerTokenLayer(env.CONTEXT7_API_KEY, 'CONTEXT7_API_KEY'),
  )
