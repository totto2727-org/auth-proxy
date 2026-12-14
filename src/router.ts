import { Effect, Option, Record, String } from 'effect'
import type { Context, Scope } from 'effect'
import { FindMyWay, HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http'

import { GatewayAuth } from './gateway-auth.ts'
import { httpStatusBadRequest, httpStatusOk } from './http-status.ts'
import { catchProxyRouteErrors, errorResponse, resolveTargetUrl } from './proxy.ts'
import type { ProxyRouteError } from './proxy.ts'

const maxRouteParamLength = 512

export const authProxyRouterConfig: Partial<FindMyWay.RouterConfig> = {
  ...FindMyWay.strictConfig,
  maxParamLength: maxRouteParamLength,
}

export type CompiledHostEffect<R> = Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  ProxyRouteError,
  Scope.Scope | HttpServerRequest.HttpServerRequest | R
>

export interface HostProxyRouterShape<R> {
  dispatch: (
    targetUrl: URL,
  ) => Effect.Effect<
    HttpServerResponse.HttpServerResponse,
    never,
    Scope.Scope | HttpServerRequest.HttpServerRequest | GatewayAuth | R
  >
}

const workerDirectRoutes = [
  HttpRouter.route(
    'GET',
    '/_health',
    HttpServerResponse.text('ok', {
      headers: { 'cache-control': 'no-store' },
      status: httpStatusOk,
    }),
  ),
]

export const makeHostProxyRouter = <R>(
  exactHostHandlers: Record<string, CompiledHostEffect<R>>,
): Effect.Effect<HostProxyRouterShape<R>, never, Scope.Scope> =>
  Effect.gen(function* () {
    const workerDirectHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(workerDirectRoutes))

    return {
      dispatch: (targetUrl) => {
        const matchedHostHandler = Record.get(exactHostHandlers, String.toLowerCase(targetUrl.hostname))
        if (Option.isSome(matchedHostHandler)) {
          return catchProxyRouteErrors(
            Effect.gen(function* () {
              const gatewayAuth = yield* GatewayAuth
              yield* gatewayAuth.verifyAuthenticated(targetUrl.hostname)
              return yield* matchedHostHandler.value
            }),
            (request, url) => `Request ${request.method} ${url.pathname} is not allowed for host ${url.hostname}`,
            targetUrl,
          )
        }
        return catchProxyRouteErrors(
          workerDirectHandler,
          (_request, url) => `No proxy policy matched host ${url.hostname}`,
          targetUrl,
        )
      },
    }
  })

export const dispatchWithRouter = <RouterService, R>(
  routerService: Context.Service<RouterService, HostProxyRouterShape<R>>,
): Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  never,
  Scope.Scope | HttpServerRequest.HttpServerRequest | GatewayAuth | RouterService | R
> =>
  Effect.gen(function* () {
    const request = yield* HttpServerRequest.HttpServerRequest
    const targetUrl = resolveTargetUrl(request)
    if (Option.isNone(targetUrl)) {
      return errorResponse(httpStatusBadRequest, 'Invalid target URL')
    }
    const router = yield* routerService
    return yield* router.dispatch(targetUrl.value)
  })
