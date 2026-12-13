import { Effect, Layer } from 'effect'
import { HttpRouter } from 'effect/http'

import { injectBearerToken } from '#src/api-token-proxy.ts'
import { configProviderLayerFromProjektorEnv } from '#src/config.ts'
import type { ProjektorConfigEnv } from '#src/config.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { makeHostProxyRouter } from '#src/router.ts'
import { createSingleTokenProxyRuntime, SingleTokenProxyRouter } from '#src/single-token-runtime.ts'
import type { UpstreamTransport } from '#src/upstream.ts'

export const projektorRoutes = [HttpRouter.route('*', '/*', injectBearerToken('PROJEKTOR_API_TOKEN'))]

export const ProjektorProxyRouterLive: Layer.Layer<SingleTokenProxyRouter> = Layer.effect(
  SingleTokenProxyRouter,
  Effect.gen(function* () {
    const projektorHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(projektorRoutes))

    return yield* makeHostProxyRouter<UpstreamTransport>({
      'projektor-api.totto2727.dev': projektorHandler,
    })
  }),
)

export const createProjektorProxyRuntime = (env: ProjektorConfigEnv): AuthProxyRuntime =>
  createSingleTokenProxyRuntime(ProjektorProxyRouterLive, configProviderLayerFromProjektorEnv(env))
