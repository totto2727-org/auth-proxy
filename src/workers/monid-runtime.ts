import { Effect, Layer } from 'effect'
import { HttpRouter } from 'effect/http'

import { injectBearerToken } from '#src/api-token-proxy.ts'
import { configProviderLayerFromMonidEnv } from '#src/config.ts'
import type { MonidConfigEnv } from '#src/config.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { makeHostProxyRouter } from '#src/router.ts'
import { createSingleTokenProxyRuntime, SingleTokenProxyRouter } from '#src/single-token-runtime.ts'
import type { UpstreamTransport } from '#src/upstream.ts'

export const monidRoutes = [HttpRouter.route('*', '/*', injectBearerToken('MONID_API_KEY'))]

export const MonidProxyRouterLive: Layer.Layer<SingleTokenProxyRouter> = Layer.effect(
  SingleTokenProxyRouter,
  Effect.gen(function* () {
    const monidHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(monidRoutes))

    return yield* makeHostProxyRouter<UpstreamTransport>({
      'api.monid.ai': monidHandler,
    })
  }),
)

export const createMonidProxyRuntime = (env: MonidConfigEnv): AuthProxyRuntime =>
  createSingleTokenProxyRuntime(MonidProxyRouterLive, configProviderLayerFromMonidEnv(env))
