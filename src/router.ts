import { Array, Effect, Layer, Option, Predicate, String } from 'effect'
import { HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http'

import { makeDefaultApiTokenProxies } from './api-token-proxy.ts'
import { runtimeRoutingConfig } from './config.ts'
import { GitHubAppTokenProvider } from './github-app.ts'
import { defaultGitHubAllowedOwners } from './github-owner.ts'
import { makeGitHubProxy } from './github-proxy.ts'
import type { GraphQLNodeOwnerResolver } from './github-proxy.ts'
import { httpStatusBadRequest, httpStatusForbidden, httpStatusOk } from './http-status.ts'
import { executeProxy, ProxyRegistry } from './proxy.ts'
import { makeTursoProxy } from './turso-proxy.ts'
import { TursoDbTokenProvider } from './turso-token.ts'

export interface AuthProxyRuntimeConfig {
  githubAllowedOwners?: string[] | undefined
  githubAllowedRepos?: string[] | undefined
  monidHosts?: string[] | undefined
  projektorHosts?: string[] | undefined
  tursoOrganizations?: string[] | undefined
  requireMarkerForBrowserTraffic?: boolean | undefined
  resolveGraphQLNodeOwner?: GraphQLNodeOwnerResolver | undefined
}

export const resolveTargetUrl = (request: HttpServerRequest.HttpServerRequest): Option.Option<URL> => {
  const candidates = [request.originalUrl, request.url]
  const absolute = Array.findFirst(
    candidates,
    (candidate) => String.startsWith('http://')(candidate) || String.startsWith('https://')(candidate),
  )
  try {
    if (Option.isSome(absolute)) {
      return Option.some(new URL(absolute.value))
    }
    const host = request.headers['x-forwarded-host'] ?? request.headers['host']
    if (Predicate.isNullish(host) || String.isEmpty(String.trim(host))) {
      return Option.none()
    }
    const proto = request.headers['x-forwarded-proto'] ?? 'https'
    return Option.some(new URL(request.url, `${proto}://${host}`))
  } catch {
    return Option.none()
  }
}

export const ProxyRegistryLive = (
  overrides?: AuthProxyRuntimeConfig,
): Layer.Layer<ProxyRegistry, never, GitHubAppTokenProvider | TursoDbTokenProvider> =>
  Layer.effect(
    ProxyRegistry,
    Effect.gen(function* () {
      const fromConfig = yield* runtimeRoutingConfig.pipe(
        Effect.orElseSucceed(() => ({
          githubAllowedOwners: undefined,
          githubAllowedRepos: undefined,
          monidHosts: undefined,
          projektorHosts: undefined,
          requireMarkerForBrowserTraffic: false,
          tursoOrganizations: undefined,
        })),
      )
      const appTokenProvider = yield* GitHubAppTokenProvider
      const tursoTokenProvider = yield* TursoDbTokenProvider
      const proxies = [
        makeGitHubProxy({
          allowedOwners: overrides?.githubAllowedOwners ?? fromConfig.githubAllowedOwners ?? defaultGitHubAllowedOwners,
          allowedRepos: overrides?.githubAllowedRepos ?? fromConfig.githubAllowedRepos,
          appTokenProvider,
          requireMarkerForBrowserTraffic:
            overrides?.requireMarkerForBrowserTraffic ?? fromConfig.requireMarkerForBrowserTraffic,
          resolveGraphQLNodeOwner: overrides?.resolveGraphQLNodeOwner,
        }),
        makeTursoProxy({
          knownOrganizations: overrides?.tursoOrganizations ?? fromConfig.tursoOrganizations,
          tokenProvider: tursoTokenProvider,
        }),
        ...makeDefaultApiTokenProxies({
          monidHosts: overrides?.monidHosts ?? fromConfig.monidHosts,
          projektorHosts: overrides?.projektorHosts ?? fromConfig.projektorHosts,
        }),
      ]
      return {
        match: (context) => Array.findFirst(proxies, (proxy) => proxy.matches(context)),
        proxies,
      }
    }),
  )

const dispatchProxyRequest = Effect.gen(function* () {
  const request = yield* HttpServerRequest.HttpServerRequest
  const targetUrl = resolveTargetUrl(request)
  if (Option.isNone(targetUrl)) {
    return HttpServerResponse.text('Invalid target URL', {
      headers: { 'cache-control': 'no-store' },
      status: httpStatusBadRequest,
    })
  }
  if (request.method === 'GET' && targetUrl.value.pathname === '/_health') {
    return HttpServerResponse.text('ok', {
      headers: { 'cache-control': 'no-store' },
      status: httpStatusOk,
    })
  }
  const registry = yield* ProxyRegistry
  const context = { request, targetUrl: targetUrl.value }
  const matched = registry.match(context)
  if (Option.isNone(matched)) {
    return HttpServerResponse.text(`No proxy policy matched host ${targetUrl.value.hostname}`, {
      headers: { 'cache-control': 'no-store' },
      status: httpStatusForbidden,
    })
  }
  return yield* executeProxy(matched.value, context)
})

export const AuthProxyRoutes = HttpRouter.add('*', '*', dispatchProxyRequest)
