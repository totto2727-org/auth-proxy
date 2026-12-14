import { Array, Data, Effect, Match, Option, String } from 'effect'
import type { Schema } from 'effect'
import { Headers, HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http'
import type { HttpMethod, HttpServerError } from 'effect/http'

import { gatewayNextProxyHeaderPolicy, sanitizeEffectHeaders } from './headers.ts'
import {
  httpStatusBadGateway,
  httpStatusBadRequest,
  httpStatusForbidden,
  httpStatusInternalServerError,
  httpStatusMethodNotAllowed,
} from './http-status.ts'
import { UpstreamTransport } from './upstream.ts'
import type { UpstreamError } from './upstream.ts'

export type DomainProxyError = Data.TaggedEnum<{
  ProxyForbidden: {
    reason: string
  }
  ProxyMethodNotAllowed: {
    reason: string
  }
  ProxyConfigInvalid: {
    reason: string
  }
  GitHubAppAuthFailure: {
    message: string
    cause: unknown
  }
}>

export const makeDomainProxyError = Data.taggedEnum<DomainProxyError>()

export type ProxyRouteError = DomainProxyError | UpstreamError | Schema.SchemaError | HttpServerError.HttpServerError

const forbiddenEncodedPathTokens: string[] = ['%2e', '%2f', '%5c', '..']

export const hasForbiddenEncodedPathToken = (pathname: string): boolean => {
  const lowered = String.toLowerCase(pathname)
  return Array.some(forbiddenEncodedPathTokens, (token) => String.includes(token)(lowered))
}

export const assertSafeEncodedPath = (pathname: string): Effect.Effect<void, DomainProxyError> =>
  hasForbiddenEncodedPathToken(pathname)
    ? Effect.fail(
        makeDomainProxyError.ProxyForbidden({
          reason: 'Path traversal or encoded delimiter sequences are not allowed',
        }),
      )
    : Effect.void

export const errorResponse = (status: number, message: string): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.text(message, {
    headers: { 'cache-control': 'no-store' },
    status,
  })

export const resolveTargetUrl = (request: HttpServerRequest.HttpServerRequest): Option.Option<URL> =>
  Option.fromNullishOr(URL.parse(request.originalUrl)).pipe(
    Option.orElse(() => Option.fromNullishOr(URL.parse(request.url))),
    Option.orElse(() => HttpServerRequest.toURL(request)),
  )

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
    const sanitized = sanitizeEffectHeaders(request.headers, gatewayNextProxyHeaderPolicy)
    const headersToStrip = stripHeaders ?? [headerName]
    const cleaned = Array.reduce(headersToStrip, sanitized, (acc, key) => Headers.remove(acc, key))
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
      ProxyMethodNotAllowed: (error) => Effect.succeed(errorResponse(httpStatusMethodNotAllowed, error.reason)),
      SchemaError: () =>
        Effect.succeed(errorResponse(httpStatusForbidden, 'Request parameters rejected by proxy policy')),
      UpstreamFailure: () => Effect.succeed(errorResponse(httpStatusBadGateway, 'Upstream request failed')),
      UpstreamForbidden: (error) => Effect.succeed(errorResponse(httpStatusForbidden, error.reason)),
      UpstreamMethodNotAllowed: (error) => Effect.succeed(errorResponse(httpStatusMethodNotAllowed, error.reason)),
    }),
  )
