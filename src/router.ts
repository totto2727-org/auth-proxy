import { Array, Context, Effect, Layer, Option, Record, String } from 'effect'
import type { Scope } from 'effect'
import type { Signature } from 'effect/crypto'
import { FindMyWay, HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http'
import type { HttpClient } from 'effect/http'

import { cloudflareBrowserRoutes, context7Routes, monidRoutes, projektorRoutes } from './api-token-proxy.ts'
import type { GitHubAppTokenProvider } from './github-app.ts'
import { githubApiRoutes, githubDotComRoutes, githubUploadsRoutes } from './github-proxy.ts'
import { httpStatusBadRequest, httpStatusForbidden, httpStatusOk } from './http-status.ts'
import { AuthProxyPolicy } from './policy.ts'
import { catchProxyRouteErrors, errorResponse, resolveTargetUrl } from './proxy.ts'
import type { ProxyRouteError } from './proxy.ts'
import { tursoDataPlaneRoutes, tursoPlatformRoutes } from './turso-proxy.ts'
import type { TursoDbTokenProvider } from './turso-token.ts'
import type { UpstreamTransport } from './upstream.ts'

const maxRouteParamLength = 512
const wildcardPrefixLength = 1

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

const matchesHostPattern = (hostname: string, pattern: string): boolean => {
  const normalizedHost = String.toLowerCase(hostname)
  const normalizedPattern = String.toLowerCase(pattern)
  if (String.startsWith('*.')(normalizedPattern)) {
    const suffix = String.slice(wildcardPrefixLength)(normalizedPattern)
    return String.endsWith(suffix)(normalizedHost) && normalizedHost.length > suffix.length
  }
  return normalizedHost === normalizedPattern
}

const hasEncodedSlash = (rawPathname: string): boolean => {
  const lower = String.toLowerCase(rawPathname)
  return String.includes('%2f')(lower) || String.includes('%5c')(lower)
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

const compileRoutes = (
  routes: HttpRouter.Route<ProxyRouteError, ProxyRouteServices>[],
): Effect.Effect<CompiledHostEffect, never, Scope.Scope> => HttpRouter.toHttpEffect(HttpRouter.addAll(routes))

export const ProxyRouterLive: Layer.Layer<ProxyRouter, never, AuthProxyPolicy> = Layer.effect(
  ProxyRouter,
  Effect.gen(function* () {
    const policy = yield* AuthProxyPolicy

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

    const exactHostEntries: [string, CompiledHostEffect][] = [
      [String.toLowerCase(policy.githubWebHost), githubWebHandler],
      [String.toLowerCase(policy.githubApiHost), githubApiHandler],
      [String.toLowerCase(policy.githubUploadsHost), githubUploadsHandler],
      [String.toLowerCase(policy.tursoApiHost), tursoApiHandler],
      ...Array.map(policy.cloudflareApiHosts, (host): [string, CompiledHostEffect] => [
        String.toLowerCase(host),
        cloudflareHandler,
      ]),
      ...Array.map(policy.context7Hosts, (host): [string, CompiledHostEffect] => [
        String.toLowerCase(host),
        context7Handler,
      ]),
      ...Array.map(policy.monidHosts, (host): [string, CompiledHostEffect] => [String.toLowerCase(host), monidHandler]),
      ...Array.map(policy.projektorHosts, (host): [string, CompiledHostEffect] => [
        String.toLowerCase(host),
        projektorHandler,
      ]),
    ]
    const exactHostMap = Record.fromEntries(exactHostEntries)

    const wildcardHostEntries: [string, CompiledHostEffect][] = [
      [policy.tursoDataPlaneHostPattern, tursoDataPlaneHandler],
    ]

    const resolveHostHandler = (hostname: string): Option.Option<CompiledHostEffect> => {
      const normalized = String.toLowerCase(hostname)
      const exact = Record.get(exactHostMap, normalized)
      if (Option.isSome(exact)) {
        return exact
      }
      return Option.map(
        Array.findFirst(wildcardHostEntries, ([pattern]) => matchesHostPattern(normalized, pattern)),
        ([, handler]) => handler,
      )
    }

    return {
      dispatch: (targetUrl) => {
        if (hasEncodedSlash(targetUrl.pathname)) {
          return Effect.succeed(errorResponse(httpStatusForbidden, 'Encoded path separators are not allowed'))
        }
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
