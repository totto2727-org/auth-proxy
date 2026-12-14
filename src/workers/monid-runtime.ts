import { Effect, Layer } from 'effect'
import { HttpRouter } from 'effect/http'

import { injectBearerToken } from '#src/api-token-proxy.ts'
import { makeUpstreamBearerTokenLayer } from '#src/config.ts'
import type { MonidConfigEnv } from '#src/config.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { makeHostProxyRouter } from '#src/router.ts'
import { createSingleTokenProxyRuntime, SingleTokenProxyRouter } from '#src/single-token-runtime.ts'
import type { SingleTokenProxyRouteServices } from '#src/single-token-runtime.ts'

export const monidRoutes = [HttpRouter.route('*', '/*', injectBearerToken)]

export const MonidProxyRouterLive: Layer.Layer<SingleTokenProxyRouter> = Layer.effect(
  SingleTokenProxyRouter,
  Effect.gen(function* () {
    const monidHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(monidRoutes))

    return yield* makeHostProxyRouter<SingleTokenProxyRouteServices>({
      'api.monid.ai': monidHandler,
    })
  }),
)

export const createMonidProxyRuntime = (env: MonidConfigEnv): AuthProxyRuntime =>
  createSingleTokenProxyRuntime(MonidProxyRouterLive, makeUpstreamBearerTokenLayer(env.MONID_API_KEY, 'MONID_API_KEY'))
