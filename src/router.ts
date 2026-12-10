import { Context, Effect, Layer, Option, Record, String } from 'effect'
import type { Scope } from 'effect'
import type { Signature } from 'effect/crypto'
import { FindMyWay, HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http'
import type { HttpClient } from 'effect/http'

import { cloudflareBrowserRoutes, context7Routes, monidRoutes, projektorRoutes } from './api-token-proxy.ts'
import type { GitHubAppTokenProvider } from './github-app.ts'
import { githubApiRoutes, githubDotComRoutes, githubUploadsRoutes } from './github-proxy.ts'
import { httpStatusBadRequest, httpStatusOk } from './http-status.ts'
import type { AuthProxyPolicy } from './policy.ts'
import { catchProxyRouteErrors, errorResponse, resolveTargetUrl } from './proxy.ts'
import type { ProxyRouteError } from './proxy.ts'
import { tursoDataPlaneRoutes, tursoPlatformRoutes } from './turso-proxy.ts'
import type { TursoDbTokenProvider } from './turso-token.ts'
import type { UpstreamTransport } from './upstream.ts'

const maxRouteParamLength = 512
const tursoDataPlaneSuffix = '.turso.io'

export const authProxyRouterConfig: Partial<FindMyWay.RouterConfig> = {
  ...FindMyWay.strictConfig,
  maxParamLength: maxRouteParamLength,
}

export type ProxyRouteServices =
  | AuthProxyPolicy
  | GitHubAppTokenProvider
  | TursoDbTokenProvider
  | HttpClient.HttpClient
  | Signature.Signature
  | UpstreamTransport

type CompiledHostEffect = Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  ProxyRouteError,
  Scope.Scope | HttpServerRequest.HttpServerRequest | ProxyRouteServices
>

export interface ProxyRouterShape {
  dispatch: (
    targetUrl: URL,
  ) => Effect.Effect<
    HttpServerResponse.HttpServerResponse,
    never,
    Scope.Scope | HttpServerRequest.HttpServerRequest | ProxyRouteServices
  >
}

export class ProxyRouter extends Context.Service<ProxyRouter, ProxyRouterShape>()('auth-proxy/ProxyRouter') {}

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

const compileRoutes = (
  routes: HttpRouter.Route<ProxyRouteError, ProxyRouteServices>[],
): Effect.Effect<CompiledHostEffect, never, Scope.Scope> => HttpRouter.toHttpEffect(HttpRouter.addAll(routes))

export const ProxyRouterLive: Layer.Layer<ProxyRouter> = Layer.effect(
  ProxyRouter,
  Effect.gen(function* () {
    const githubWebHandler = yield* compileRoutes(githubDotComRoutes)
    const githubApiHandler = yield* compileRoutes(githubApiRoutes)
    const githubUploadsHandler = yield* compileRoutes(githubUploadsRoutes)
    const tursoApiHandler = yield* compileRoutes(tursoPlatformRoutes)
    const tursoDataPlaneHandler = yield* compileRoutes(tursoDataPlaneRoutes)
    const cloudflareHandler = yield* compileRoutes(cloudflareBrowserRoutes)
    const context7Handler = yield* compileRoutes(context7Routes)
    const monidHandler = yield* compileRoutes(monidRoutes)
    const projektorHandler = yield* compileRoutes(projektorRoutes)
    const workerDirectHandler = yield* compileRoutes(workerDirectRoutes)

    const exactHostHandlers: Record<string, CompiledHostEffect> = {
      'api.cloudflare.com': cloudflareHandler,
      'api.github.com': githubApiHandler,
      'api.monid.ai': monidHandler,
      'api.turso.tech': tursoApiHandler,
      'context7.com': context7Handler,
      'github.com': githubWebHandler,
      'mcp.context7.com': context7Handler,
      'projektor-api.totto2727.dev': projektorHandler,
      'uploads.github.com': githubUploadsHandler,
    }

    const resolveHostHandler = (hostname: string): Option.Option<CompiledHostEffect> => {
      const normalized = String.toLowerCase(hostname)
      const exact = Record.get(exactHostHandlers, normalized)
      if (Option.isSome(exact)) {
        return exact
      }
      if (String.endsWith(tursoDataPlaneSuffix)(normalized) && normalized.length > tursoDataPlaneSuffix.length) {
        return Option.some(tursoDataPlaneHandler)
      }
      return Option.none()
    }

    return {
      dispatch: (targetUrl) => {
        const matchedHostHandler = resolveHostHandler(targetUrl.hostname)
        if (Option.isSome(matchedHostHandler)) {
          return catchProxyRouteErrors(
            matchedHostHandler.value,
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
  }),
)

export const dispatchProxyRequest: Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  never,
  Scope.Scope | HttpServerRequest.HttpServerRequest | ProxyRouter | ProxyRouteServices
> = Effect.gen(function* () {
  const request = yield* HttpServerRequest.HttpServerRequest
  const targetUrl = resolveTargetUrl(request)
  if (Option.isNone(targetUrl)) {
    return errorResponse(httpStatusBadRequest, 'Invalid target URL')
  }
  const router = yield* ProxyRouter
  return yield* router.dispatch(targetUrl.value)
})
