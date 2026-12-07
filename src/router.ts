import { Array, Effect, Layer, Option, Predicate, String } from 'effect'
import { HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http'

import { makeDefaultApiTokenProxies } from './api-token-proxy.ts'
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

export const parseCsvList = (raw: string | undefined): string[] | undefined => {
  if (Predicate.isNullish(raw)) {
    return undefined
  }
  const split = String.split(',')(raw)
  const trimmed = Array.map(split, (item) => String.trim(item))
  const items = Array.filter(trimmed, (item) => !String.isEmpty(item))
  return Array.isReadonlyArrayEmpty(items) ? undefined : items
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
  config?: AuthProxyRuntimeConfig,
): Layer.Layer<ProxyRegistry, never, GitHubAppTokenProvider | TursoDbTokenProvider> =>
  Layer.effect(
    ProxyRegistry,
    Effect.gen(function* () {
      const appTokenProvider = yield* GitHubAppTokenProvider
      const tursoTokenProvider = yield* TursoDbTokenProvider
      const proxies = [
        makeGitHubProxy({
          allowedOwners: config?.githubAllowedOwners ?? defaultGitHubAllowedOwners,
          allowedRepos: config?.githubAllowedRepos,
          appTokenProvider,
          requireMarkerForBrowserTraffic: config?.requireMarkerForBrowserTraffic,
          resolveGraphQLNodeOwner: config?.resolveGraphQLNodeOwner,
        }),
        makeTursoProxy({
          knownOrganizations: config?.tursoOrganizations,
          tokenProvider: tursoTokenProvider,
        }),
        ...makeDefaultApiTokenProxies({
          monidHosts: config?.monidHosts,
          projektorHosts: config?.projektorHosts,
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
