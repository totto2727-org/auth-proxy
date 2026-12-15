import { Context, Effect, Layer, Option, Redacted, Schema, String } from 'effect'
import { FetchHttpClient, Headers, HttpEffect, HttpMiddleware, HttpRouter, HttpServerRequest } from 'effect/http'
import type { HttpClient } from 'effect/http'

import { CloudflareAccountId, makeCloudflareAccountId } from '#src/cloudflare-account.ts'
import { makeUpstreamBearerToken, UpstreamBearerToken } from '#src/config.ts'
import type { CloudflareBrowserConfigEnv } from '#src/config.ts'
import { GatewayAuthDeny } from '#src/gateway-auth.ts'
import { createGatewayRuntime } from '#src/gateway-middleware.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { crossOriginDirectFetchHeaderPolicy, sanitizeHeaders } from '#src/headers.ts'
import { makeDomainProxyError, resolveTargetUrl } from '#src/proxy.ts'
import { authProxyRouterConfig, dispatchWithRouter, makeHostProxyRouter } from '#src/router.ts'
import type { HostProxyRouterShape } from '#src/router.ts'
import { forwardViaHttpClient } from '#src/upstream.ts'

const cloudflareApiOrigin = 'https://api.cloudflare.com'

const AccountPathParams = Schema.Struct({
  accountId: Schema.NonEmptyString,
})

const decodeAccountPathParams = HttpRouter.schemaPathParams(AccountPathParams)

export type CloudflareBrowserProxyRouteServices = CloudflareAccountId | HttpClient.HttpClient | UpstreamBearerToken

const requireCloudflareAccountMiddleware = HttpMiddleware.make((app) =>
  Effect.gen(function* () {
    const { accountId: requestedAccountId } = yield* decodeAccountPathParams
    const configuredAccount = yield* CloudflareAccountId
    const allowedAccountId = yield* configuredAccount.accountId
    if (String.toLowerCase(requestedAccountId) !== String.toLowerCase(allowedAccountId)) {
      yield* Effect.fail(
        makeDomainProxyError.ProxyForbidden({
          reason: 'Cloudflare Browser Rendering request accountId does not match configured account',
        }),
      )
    }
    return yield* app
  }),
)

const forwardCloudflareBrowserRequest = Effect.gen(function* () {
  const request = yield* HttpServerRequest.HttpServerRequest
  const targetUrl = resolveTargetUrl(request)
  if (Option.isNone(targetUrl)) {
    return yield* Effect.fail(makeDomainProxyError.ProxyConfigInvalid({ reason: 'Missing target URL' }))
  }
  const bearerToken = yield* UpstreamBearerToken
  const token = yield* bearerToken.token
  const upstreamUrl = new URL(`${targetUrl.value.pathname}${targetUrl.value.search}`, cloudflareApiOrigin)
  const sanitized = sanitizeHeaders(request.headers, crossOriginDirectFetchHeaderPolicy)
  const headers = Headers.set(sanitized, 'authorization', `Bearer ${Redacted.value(token)}`)
  return yield* forwardViaHttpClient({
    headers,
    request,
    targetUrl: upstreamUrl,
  })
})

export const cloudflareBrowserRoutes = [
  HttpRouter.route(
    '*',
    '/client/v4/accounts/:accountId/browser-rendering/*',
    forwardCloudflareBrowserRequest.pipe(requireCloudflareAccountMiddleware),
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

export const createCloudflareBrowserProxyRuntime = (): AuthProxyRuntime<CloudflareBrowserConfigEnv> => {
  const staticAppLayer = CloudflareBrowserProxyRouterLive.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root defaults GatewayAuth to deny for direct fetch.
    Layer.provideMerge(GatewayAuthDeny),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides FetchHttpClient for direct api.cloudflare.com egress.
    Layer.provideMerge(FetchHttpClient.layer),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides strict HttpRouter.RouterConfig.
    Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
  )

  return createGatewayRuntime(
    HttpEffect.toWebHandlerLayer(dispatchCloudflareBrowserProxyRequest, staticAppLayer),
    (env) =>
      Context.make(
        UpstreamBearerToken,
        makeUpstreamBearerToken(env.CLOUDFLARE_BROWSER_RUN_TOKEN, 'CLOUDFLARE_BROWSER_RUN_TOKEN'),
      ).pipe(
        Context.add(CloudflareAccountId, makeCloudflareAccountId(env.CLOUDFLARE_ACCOUNT_ID, 'CLOUDFLARE_ACCOUNT_ID')),
      ),
  )
}
