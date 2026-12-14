import { Context, Effect, Layer, Option, Redacted } from 'effect'
import { FetchHttpClient, Headers, HttpEffect, HttpRouter, HttpServerRequest } from 'effect/http'
import type { HttpClient } from 'effect/http'

import { makeUpstreamBearerTokenLayer, UpstreamBearerToken } from '#src/config.ts'
import type { CloudflareBrowserConfigEnv } from '#src/config.ts'
import { GatewayAuth, GatewayAuthDeny } from '#src/gateway-auth.ts'
import { createGatewayRuntime } from '#src/gateway-middleware.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { makeDomainProxyError, resolveTargetUrl } from '#src/proxy.ts'
import { authProxyRouterConfig, dispatchWithRouter, makeHostProxyRouter } from '#src/router.ts'
import type { HostProxyRouterShape } from '#src/router.ts'
import { forwardViaHttpClient } from '#src/upstream.ts'

const cloudflareApiOrigin = 'https://api.cloudflare.com'

export type CloudflareBrowserProxyRouteServices = GatewayAuth | HttpClient.HttpClient | UpstreamBearerToken

export const cloudflareBrowserRoutes = [
  HttpRouter.route(
    '*',
    '/client/v4/accounts/:accountId/browser-rendering/*',
    Effect.gen(function* () {
      const gatewayAuth = yield* GatewayAuth
      yield* gatewayAuth.verifyAuthenticated
      const bearerToken = yield* UpstreamBearerToken
      const token = yield* bearerToken.token
      const request = yield* HttpServerRequest.HttpServerRequest
      const targetUrl = resolveTargetUrl(request)
      if (Option.isNone(targetUrl)) {
        return yield* Effect.fail(makeDomainProxyError.ProxyConfigInvalid({ reason: 'Missing target URL' }))
      }
      const upstreamUrl = new URL(`${targetUrl.value.pathname}${targetUrl.value.search}`, cloudflareApiOrigin)
      const withoutAuth = Headers.remove(request.headers, 'authorization')
      const withoutHost = Headers.remove(withoutAuth, 'host')
      const headers = Headers.set(withoutHost, 'authorization', `Bearer ${Redacted.value(token)}`)
      return yield* forwardViaHttpClient({
        headers,
        request,
        targetUrl: upstreamUrl,
      })
    }),
  ),
]

export class CloudflareBrowserProxyRouter extends Context.Service<
  CloudflareBrowserProxyRouter,
  HostProxyRouterShape<CloudflareBrowserProxyRouteServices>
>()('auth-proxy/CloudflareBrowserProxyRouter') {}

export const CloudflareBrowserProxyRouterLive: Layer.Layer<CloudflareBrowserProxyRouter> = Layer.effect(
  CloudflareBrowserProxyRouter,
  Effect.gen(function* () {
    const cloudflareHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(cloudflareBrowserRoutes))

    return yield* makeHostProxyRouter<CloudflareBrowserProxyRouteServices>({
      'browser-api.totto2727.dev': cloudflareHandler,
    })
  }),
)

export const dispatchCloudflareBrowserProxyRequest = dispatchWithRouter(CloudflareBrowserProxyRouter)

export const createCloudflareBrowserProxyRuntime = (env: CloudflareBrowserConfigEnv): AuthProxyRuntime => {
  const appLayer = CloudflareBrowserProxyRouterLive.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root defaults GatewayAuth to deny for direct fetch.
    Layer.provideMerge(GatewayAuthDeny),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides FetchHttpClient for direct api.cloudflare.com egress.
    Layer.provideMerge(FetchHttpClient.layer),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides strict HttpRouter.RouterConfig.
    Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides typed Cloudflare Browser token from Worker env.
    Layer.provideMerge(makeUpstreamBearerTokenLayer(env.CLOUDFLARE_BROWSER_RUN_TOKEN, 'CLOUDFLARE_BROWSER_RUN_TOKEN')),
  )

  return createGatewayRuntime(HttpEffect.toWebHandlerLayer(dispatchCloudflareBrowserProxyRequest, appLayer))
}
