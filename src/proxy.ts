import { Array, Data, Effect, Match, Option, Predicate, Schema, String } from 'effect'
import type { Config } from 'effect'
import { Headers, HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http'
import type { HttpMethod, HttpServerError } from 'effect/http'

import {
  httpStatusBadGateway,
  httpStatusBadRequest,
  httpStatusForbidden,
  httpStatusInternalServerError,
  httpStatusServiceUnavailable,
} from './http-status.ts'
import { UpstreamTransport } from './upstream.ts'
import type { UpstreamError } from './upstream.ts'

export type DomainProxyError = Data.TaggedEnum<{
  ProxyForbidden: {
    reason: string
  }
  ProxyConfigInvalid: {
    reason: string
  }
  GitHubAppAuthFailure: {
    message: string
    cause: unknown
  }
  TursoAuthFailure: {
    message: string
    cause: unknown
  }
}>

export const makeDomainProxyError = Data.taggedEnum<DomainProxyError>()

export type ProxyRouteError =
  | DomainProxyError
  | Config.ConfigError
  | UpstreamError
  | Schema.SchemaError
  | HttpServerError.HttpServerError

// Reject decoded path parameters containing path separators or dot-segment traversal.
export const SafePathSegment = Schema.NonEmptyString.pipe(
  Schema.check(
    Schema.makeFilter(
      (segment) =>
        !String.includes('/')(segment) && !String.includes('\\')(segment) && segment !== '.' && segment !== '..',
    ),
  ),
)

export const errorResponse = (status: number, message: string): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.text(message, {
    headers: { 'cache-control': 'no-store' },
    status,
  })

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

export const routesForMethods = <E, R>(
  methods: HttpMethod.HttpMethod[],
  path: HttpRouter.PathInput,
  handler: Effect.Effect<HttpServerResponse.HttpServerResponse, E, R>,
): HttpRouter.Route<E, Exclude<R, HttpRouter.Provided>>[] =>
  Array.map(methods, (method) => HttpRouter.route(method, path, handler))

export interface ForwardWithHeaderInput {
  headerName: string
  headerValue: string
  stripHeaders?: string[] | undefined
  bodyOverride?: Uint8Array | undefined
}

export const forwardWithInjectedHeader = ({
  bodyOverride,
  headerName,
  headerValue,
  stripHeaders,
}: ForwardWithHeaderInput): Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  DomainProxyError | UpstreamError,
  HttpServerRequest.HttpServerRequest | UpstreamTransport
> =>
  Effect.gen(function* () {
    const request = yield* HttpServerRequest.HttpServerRequest
    const targetUrl = resolveTargetUrl(request)
    if (Option.isNone(targetUrl)) {
      return yield* Effect.fail(makeDomainProxyError.ProxyConfigInvalid({ reason: 'Missing target URL' }))
    }
    const headersToStrip = stripHeaders ?? [headerName]
    const cleaned = Array.reduce(headersToStrip, request.headers, (acc, key) => Headers.remove(acc, key))
    const headers = Headers.set(cleaned, headerName, headerValue)
    const transport = yield* UpstreamTransport
    return yield* transport.forward({
      bodyOverride,
      headers,
      request,
      targetUrl: targetUrl.value,
    })
  })

export const catchProxyRouteErrors = <R>(
  effect: Effect.Effect<HttpServerResponse.HttpServerResponse, ProxyRouteError, R>,
  unmatchedMessage: (request: HttpServerRequest.HttpServerRequest, targetUrl: URL) => string,
  targetUrl: URL,
): Effect.Effect<HttpServerResponse.HttpServerResponse, never, R | HttpServerRequest.HttpServerRequest> =>
  effect.pipe(
    Effect.catchTags({
      ConfigError: () => Effect.succeed(errorResponse(httpStatusServiceUnavailable, 'Required secret is unavailable')),
      GitHubAppAuthFailure: () =>
        Effect.succeed(errorResponse(httpStatusBadGateway, 'GitHub App authentication failed')),
      HttpServerError: (error) =>
        Effect.gen(function* () {
          const request = yield* HttpServerRequest.HttpServerRequest
          return Match.value(error.reason).pipe(
            Match.tag('RouteNotFound', () => errorResponse(httpStatusForbidden, unmatchedMessage(request, targetUrl))),
            Match.tag('RequestParseError', () => errorResponse(httpStatusBadRequest, 'Invalid proxy request')),
            Match.orElse(() => errorResponse(httpStatusInternalServerError, 'Internal proxy router error')),
          )
        }),
      ProxyConfigInvalid: () =>
        Effect.succeed(errorResponse(httpStatusInternalServerError, 'Proxy configuration error')),
      ProxyForbidden: (error) => Effect.succeed(errorResponse(httpStatusForbidden, error.reason)),
      SchemaError: () =>
        Effect.succeed(errorResponse(httpStatusForbidden, 'Request parameters rejected by proxy policy')),
      TursoAuthFailure: () => Effect.succeed(errorResponse(httpStatusBadGateway, 'Turso authentication failed')),
      UpstreamFailure: () => Effect.succeed(errorResponse(httpStatusBadGateway, 'Upstream request failed')),
    }),
  )
