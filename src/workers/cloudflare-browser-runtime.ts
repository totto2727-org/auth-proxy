import { Effect, Layer } from 'effect'
import { HttpRouter } from 'effect/http'

import { injectBearerToken } from '#src/api-token-proxy.ts'
import { configProviderLayerFromCloudflareBrowserEnv } from '#src/config.ts'
import type { CloudflareBrowserConfigEnv } from '#src/config.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { makeHostProxyRouter } from '#src/router.ts'
import { createSingleTokenProxyRuntime, SingleTokenProxyRouter } from '#src/single-token-runtime.ts'
import type { UpstreamTransport } from '#src/upstream.ts'

export const cloudflareBrowserRoutes = [
  HttpRouter.route(
    '*',
    '/client/v4/accounts/:accountId/browser-rendering/*',
    injectBearerToken('CLOUDFLARE_BROWSER_RUN_TOKEN'),
  ),
]

export const CloudflareBrowserProxyRouterLive: Layer.Layer<SingleTokenProxyRouter> = Layer.effect(
  SingleTokenProxyRouter,
  Effect.gen(function* () {
    const cloudflareHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(cloudflareBrowserRoutes))

    return yield* makeHostProxyRouter<UpstreamTransport>({
      'api.cloudflare.com': cloudflareHandler,
    })
  }),
)

export const createCloudflareBrowserProxyRuntime = (env: CloudflareBrowserConfigEnv): AuthProxyRuntime =>
  createSingleTokenProxyRuntime(CloudflareBrowserProxyRouterLive, configProviderLayerFromCloudflareBrowserEnv(env))
