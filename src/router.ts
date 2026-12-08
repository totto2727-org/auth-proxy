import { Array, Effect, Option, Predicate, String } from 'effect'
import { HttpServerRequest, HttpServerResponse } from 'effect/http'
import type { HttpClient } from 'effect/http'

import { makeDefaultApiTokenProxies } from './api-token-proxy.ts'
import type { GitHubAppTokenProvider } from './github-app.ts'
import { makeGitHubProxy } from './github-proxy.ts'
import { httpStatusBadRequest, httpStatusForbidden, httpStatusOk } from './http-status.ts'
import { executeProxy } from './proxy.ts'
import type { ProxyHandler } from './proxy.ts'
import { makeTursoProxy } from './turso-proxy.ts'
import type { TursoDbTokenProvider } from './turso-token.ts'
import type { UpstreamTransport } from './upstream.ts'

export type ProxyServices = GitHubAppTokenProvider | TursoDbTokenProvider | HttpClient.HttpClient

const defaultProxies: ProxyHandler<ProxyServices>[] = [
  makeGitHubProxy(),
  makeTursoProxy(),
  ...makeDefaultApiTokenProxies(),
]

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

export const makeDispatchProxyRequest = (
  proxies: ProxyHandler<ProxyServices>[] = defaultProxies,
): Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  never,
  HttpServerRequest.HttpServerRequest | ProxyServices | UpstreamTransport
> =>
  Effect.gen(function* () {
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
    const context = { request, targetUrl: targetUrl.value }
    const matched = Array.findFirst(proxies, (proxy) => proxy.matches(context))
    if (Option.isNone(matched)) {
      return HttpServerResponse.text(`No proxy policy matched host ${targetUrl.value.hostname}`, {
        headers: { 'cache-control': 'no-store' },
        status: httpStatusForbidden,
      })
    }
    return yield* executeProxy(matched.value, context)
  })

export const dispatchProxyRequest = makeDispatchProxyRequest()
