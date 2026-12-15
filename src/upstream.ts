import type { GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { Array, Context, Data, Effect, Layer, Option, Predicate, Record, Result } from 'effect'
import { Headers, HttpBody, HttpClient, HttpClientRequest, HttpServerResponse } from 'effect/http'
import type { HttpMethod, HttpServerRequest } from 'effect/http'

import { hopByHopSanitizePolicy, sanitizeHeaders } from './headers.ts'

export type UpstreamError = Data.TaggedEnum<{
  UpstreamFailure: {
    message: string
    cause: unknown
  }
  UpstreamForbidden: {
    reason: string
  }
  UpstreamMethodNotAllowed: {
    reason: string
  }
}>

export const makeUpstreamError = Data.taggedEnum<UpstreamError>()

export interface ForwardOptions {
  request: HttpServerRequest.HttpServerRequest
  targetUrl: URL
  headers: Headers.Headers
}

export interface UpstreamTransportShape {
  forward: (options: ForwardOptions) => Effect.Effect<HttpServerResponse.HttpServerResponse, UpstreamError>
}

export class UpstreamTransport extends Context.Service<UpstreamTransport, UpstreamTransportShape>()(
  'auth-proxy/UpstreamTransport',
) {}

// Default fail-closed transport for direct fetch() invocations that have no Gateway next() binding.
export const UpstreamTransportDeny: Layer.Layer<UpstreamTransport> = Layer.succeed(UpstreamTransport, {
  forward: () =>
    Effect.fail(
      makeUpstreamError.UpstreamForbidden({
        reason: 'Direct fetch upstream forwarding is disabled; use Cloudflare Gateway',
      }),
    ),
})

const methodHasBody = (method: string): boolean => method !== 'GET' && method !== 'HEAD'

export const stripHopByHopHeaders = (headers: Headers.Headers): Headers.Headers =>
  sanitizeHeaders(headers, hopByHopSanitizePolicy)

const toHttpMethod = (method: string): Option.Option<HttpMethod.HttpMethod> => {
  if (method === 'GET') {
    return Option.some('GET')
  }
  if (method === 'POST') {
    return Option.some('POST')
  }
  if (method === 'PUT') {
    return Option.some('PUT')
  }
  if (method === 'DELETE') {
    return Option.some('DELETE')
  }
  if (method === 'PATCH') {
    return Option.some('PATCH')
  }
  if (method === 'HEAD') {
    return Option.some('HEAD')
  }
  if (method === 'OPTIONS') {
    return Option.some('OPTIONS')
  }
  return Option.none()
}

const isConsumedWebRequestBody = (request: HttpServerRequest.HttpServerRequest): boolean =>
  request.source instanceof Request && request.source.bodyUsed

const buildOutgoingRequest = (
  resolvedMethod: HttpMethod.HttpMethod,
  { headers, request, targetUrl }: ForwardOptions,
): Effect.Effect<HttpClientRequest.HttpClientRequest> =>
  Effect.gen(function* () {
    const sanitized = stripHopByHopHeaders(headers)
    const base = HttpClientRequest.make(resolvedMethod)(targetUrl.toString())
    if (!methodHasBody(resolvedMethod)) {
      return base.pipe(HttpClientRequest.setHeaders(sanitized), HttpClientRequest.setBody(HttpBody.empty))
    }
    if (isConsumedWebRequestBody(request)) {
      const bodyText = yield* request.text.pipe(Effect.orElseSucceed(() => ''))
      const contentType = sanitized['content-type'] ?? 'application/json'
      const headersWithoutContentLength = Headers.remove(sanitized, 'content-length')
      return base.pipe(
        HttpClientRequest.setHeaders(headersWithoutContentLength),
        HttpClientRequest.setBody(HttpBody.text(bodyText, contentType)),
      )
    }
    return base.pipe(
      HttpClientRequest.setHeaders(sanitized),
      HttpClientRequest.setBody(HttpBody.stream(request.stream, sanitized['content-type'])),
    )
  })

export const makeForwardViaHttpClient: Effect.Effect<
  (options: ForwardOptions) => Effect.Effect<HttpServerResponse.HttpServerResponse, UpstreamError>,
  never,
  HttpClient.HttpClient
> = Effect.gen(function* () {
  const client = yield* HttpClient.HttpClient
  return Effect.fn('UpstreamTransport.forward')(function* (options: ForwardOptions) {
    const resolvedMethod = toHttpMethod(options.request.method)
    if (Option.isNone(resolvedMethod)) {
      return yield* Effect.fail(
        makeUpstreamError.UpstreamMethodNotAllowed({
          reason: `HTTP method ${options.request.method} is not supported by proxy`,
        }),
      )
    }
    const outgoing = yield* buildOutgoingRequest(resolvedMethod.value, options)
    const upstreamResponse = yield* client.execute(outgoing).pipe(
      Effect.mapError((cause) =>
        makeUpstreamError.UpstreamFailure({
          cause,
          message: `Upstream request to ${options.targetUrl.host} failed`,
        }),
      ),
    )
    return HttpServerResponse.stream(upstreamResponse.stream, {
      headers: stripHopByHopHeaders(upstreamResponse.headers),
      status: upstreamResponse.status,
    })
  })
})

export const forwardViaHttpClient = (
  options: ForwardOptions,
): Effect.Effect<HttpServerResponse.HttpServerResponse, UpstreamError, HttpClient.HttpClient> =>
  Effect.flatMap(makeForwardViaHttpClient, (forward) => forward(options))

export const UpstreamTransportFromHttpClient: Layer.Layer<UpstreamTransport, never, HttpClient.HttpClient> =
  Layer.effect(
    UpstreamTransport,
    Effect.map(makeForwardViaHttpClient, (forward) => ({ forward })),
  )

const toStringHeaderEntries = (headers: Headers.Headers): [string, string][] =>
  Array.filterMap(Record.toEntries(headers), ([key, value]) =>
    Predicate.isString(value) ? Result.succeed([key, value] as [string, string]) : Result.failVoid,
  )

const resolveGatewayBody = (
  method: HttpMethod.HttpMethod,
  request: HttpServerRequest.HttpServerRequest,
  originalRequest: Request,
): Effect.Effect<{ body: BodyInit | undefined; stripContentLength: boolean }> => {
  if (!methodHasBody(method)) {
    return Effect.succeed({ body: undefined, stripContentLength: false })
  }
  if (originalRequest.bodyUsed) {
    return request.text.pipe(
      Effect.orElseSucceed(() => ''),
      Effect.map((bodyText) => ({ body: bodyText, stripContentLength: true })),
    )
  }
  return Effect.succeed({ body: originalRequest.body ?? undefined, stripContentLength: false })
}

// Cloudflare Gateway Forward requires calling next(request) at most once with a native Request.
// Traffic traverses Gateway egress and TLS without buffering the request or response stream.
export const makeGatewayNextUpstreamTransport = (
  continueToUpstream: GatewayMiddlewareNext,
  originalRequest: Request,
): UpstreamTransportShape => ({
  forward: ({ headers, request }) =>
    Effect.gen(function* () {
      const resolvedMethod = toHttpMethod(request.method)
      if (Option.isNone(resolvedMethod)) {
        return yield* Effect.fail(
          makeUpstreamError.UpstreamMethodNotAllowed({
            reason: `HTTP method ${request.method} is not supported by proxy`,
          }),
        )
      }
      const { body, stripContentLength } = yield* resolveGatewayBody(resolvedMethod.value, request, originalRequest)
      const baseSanitized = stripHopByHopHeaders(headers)
      const sanitized = stripContentLength ? Headers.remove(baseSanitized, 'content-length') : baseSanitized
      const nativeHeaders = new globalThis.Headers(toStringHeaderEntries(sanitized))
      if (stripContentLength && !nativeHeaders.has('content-type')) {
        nativeHeaders.set('content-type', 'application/json')
      }
      const init: RequestInit & { duplex?: 'half' } = Predicate.isNotNullish(body)
        ? { body, duplex: 'half', headers: nativeHeaders, method: resolvedMethod.value }
        : { headers: nativeHeaders, method: resolvedMethod.value }
      const forwarded = new Request(originalRequest.url, init)
      const response = yield* Effect.tryPromise({
        catch: (cause) =>
          makeUpstreamError.UpstreamFailure({
            cause,
            message: 'Cloudflare Gateway next() forwarding failed',
          }),
        try: async () => {
          const upstreamResponse = await continueToUpstream(forwarded)
          return upstreamResponse
        },
      })
      return HttpServerResponse.raw(response)
    }),
})
