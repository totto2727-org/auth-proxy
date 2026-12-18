import { Array, Data, Effect, Match, Option, Predicate, Record } from 'effect'
import type { Schema } from 'effect'
import { Headers, HttpClientError, HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http'
import type { HttpMethod, HttpServerError } from 'effect/http'

import { gatewayNextProxyHeaderPolicy, sanitizeHeaders } from './headers.ts'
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
}

export interface ForwardTextWithHeaderInput extends ForwardWithHeaderInput {
  bodyText: string
}

const prepareForwardRequest = ({
  headerName,
  headerValue,
  stripHeaders,
}: ForwardWithHeaderInput): Effect.Effect<
  { headers: Headers.Headers; request: HttpServerRequest.HttpServerRequest; targetUrl: URL },
  DomainProxyError,
  HttpServerRequest.HttpServerRequest
> =>
  Effect.gen(function* () {
    const request = yield* HttpServerRequest.HttpServerRequest
    const targetUrl = resolveTargetUrl(request)
    if (Option.isNone(targetUrl)) {
      return yield* Effect.fail(makeDomainProxyError.ProxyConfigInvalid({ reason: 'Missing target URL' }))
    }
    const sanitized = sanitizeHeaders(request.headers, gatewayNextProxyHeaderPolicy)
    const headersToStrip = stripHeaders ?? [headerName]
    const cleaned = Array.reduce(headersToStrip, sanitized, (acc, key) => Headers.remove(acc, key))
    const headers = Headers.set(cleaned, headerName, headerValue)
    return { headers, request, targetUrl: targetUrl.value }
  })

export const forwardWithInjectedHeader = (
  input: ForwardWithHeaderInput,
): Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  DomainProxyError | UpstreamError,
  HttpServerRequest.HttpServerRequest | UpstreamTransport
> =>
  Effect.gen(function* () {
    const prepared = yield* prepareForwardRequest(input)
    const transport = yield* UpstreamTransport
    return yield* transport.forward(prepared)
  })

export const forwardTextWithInjectedHeader = ({
  bodyText,
  ...headerInput
}: ForwardTextWithHeaderInput): Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  DomainProxyError | UpstreamError,
  HttpServerRequest.HttpServerRequest | UpstreamTransport
> =>
  Effect.gen(function* () {
    const prepared = yield* prepareForwardRequest(headerInput)
    const transport = yield* UpstreamTransport
    return yield* transport.forwardText({ ...prepared, bodyText })
  })

const httpClientErrorReasonKind = (reason: HttpClientError.HttpClientErrorReason): string =>
  Match.value(reason).pipe(
    Match.tagsExhaustive({
      DecodeError: () => 'DecodeError',
      EmptyBodyError: () => 'EmptyBodyError',
      EncodeError: () => 'EncodeError',
      InvalidUrlError: () => 'InvalidUrlError',
      StatusCodeError: () => 'StatusCodeError',
      TransportError: () => 'TransportError',
    }),
  )

const describeErrorDetails = (cause: unknown): [string, string][] =>
  Predicate.isError(cause)
    ? [
        ['causeName', cause.name],
        ['causeMessage', cause.message],
      ]
    : []

// Extracts non-secret transport diagnostics only; never logs HttpClientRequest headers or query parameters.
const describeUpstreamFailure = (cause: unknown): Record<string, string> => {
  if (HttpClientError.isHttpClientError(cause)) {
    const { reason } = cause
    const descriptionEntry: [string, string][] = Predicate.isNotNullish(reason.description)
      ? [['description', reason.description]]
      : []
    return Record.fromEntries([
      ['reason', httpClientErrorReasonKind(reason)],
      ...descriptionEntry,
      ...describeErrorDetails(reason.cause),
    ])
  }
  return Record.fromEntries(describeErrorDetails(cause))
}

export const catchProxyRouteErrorsMiddleware =
  (
    unmatchedMessage: (request: HttpServerRequest.HttpServerRequest, targetUrl: URL) => string,
    targetUrl: URL,
  ): (<R>(
    app: Effect.Effect<HttpServerResponse.HttpServerResponse, ProxyRouteError, R>,
  ) => Effect.Effect<HttpServerResponse.HttpServerResponse, never, R | HttpServerRequest.HttpServerRequest>) =>
  (app) =>
    app.pipe(
      Effect.catchTags({
        GitHubAppAuthFailure: () =>
          Effect.succeed(errorResponse(httpStatusBadGateway, 'GitHub App authentication failed')),
        HttpServerError: (error) =>
          Effect.gen(function* () {
            const request = yield* HttpServerRequest.HttpServerRequest
            return Match.value(error.reason).pipe(
              Match.tag('RouteNotFound', () =>
                errorResponse(httpStatusForbidden, unmatchedMessage(request, targetUrl)),
              ),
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
        UpstreamFailure: (error) =>
          Effect.logError(error.message).pipe(
            Effect.annotateLogs(describeUpstreamFailure(error.cause)),
            Effect.as(errorResponse(httpStatusBadGateway, 'Upstream request failed')),
          ),
        UpstreamForbidden: (error) => Effect.succeed(errorResponse(httpStatusForbidden, error.reason)),
        UpstreamMethodNotAllowed: (error) => Effect.succeed(errorResponse(httpStatusMethodNotAllowed, error.reason)),
      }),
    )
