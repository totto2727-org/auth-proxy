import type { GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { Array, Context, Data, Effect, Layer, Option, Predicate, Record, Result } from 'effect'
import { HttpBody, HttpClient, HttpClientRequest, HttpServerResponse } from 'effect/http'
import type { Headers, HttpMethod, HttpServerRequest } from 'effect/http'

import { hopByHopSanitizePolicy, sanitizeEffectHeaders } from './headers.ts'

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
  bodyOverride?: Uint8Array | undefined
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
  sanitizeEffectHeaders(headers, hopByHopSanitizePolicy)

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

const buildOutgoingBody = (
  request: HttpServerRequest.HttpServerRequest,
  bodyOverride: Uint8Array | undefined,
): HttpBody.HttpBody => {
  if (!methodHasBody(request.method)) {
    return HttpBody.empty
  }
  if (Predicate.isNotNullish(bodyOverride)) {
    return HttpBody.uint8Array(bodyOverride)
  }
  return HttpBody.stream(request.stream)
}

export const makeForwardViaHttpClient: Effect.Effect<
  (options: ForwardOptions) => Effect.Effect<HttpServerResponse.HttpServerResponse, UpstreamError>,
  never,
  HttpClient.HttpClient
> = Effect.gen(function* () {
  const client = yield* HttpClient.HttpClient
  return Effect.fn('UpstreamTransport.forward')(function* ({
    bodyOverride,
    headers,
    request,
    targetUrl,
  }: ForwardOptions) {
    const resolvedMethod = toHttpMethod(request.method)
    if (Option.isNone(resolvedMethod)) {
      return yield* Effect.fail(
        makeUpstreamError.UpstreamMethodNotAllowed({
          reason: `HTTP method ${request.method} is not supported by proxy`,
        }),
      )
    }
    const sanitized = stripHopByHopHeaders(headers)
    const outgoing = HttpClientRequest.make(resolvedMethod.value)(targetUrl.toString()).pipe(
      HttpClientRequest.setHeaders(sanitized),
      HttpClientRequest.setBody(buildOutgoingBody(request, bodyOverride)),
    )
    const upstreamResponse = yield* client.execute(outgoing).pipe(
      Effect.mapError((cause) =>
        makeUpstreamError.UpstreamFailure({
          cause,
          message: `Upstream request to ${targetUrl.host} failed`,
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
  method: string,
  bodyOverride: Uint8Array | undefined,
  originalRequest: Request,
): BodyInit | undefined => {
  if (!methodHasBody(method)) {
    return undefined
  }
  if (Predicate.isNotNullish(bodyOverride)) {
    return new Uint8Array(bodyOverride)
  }
  return originalRequest.body ?? undefined
}

// Cloudflare Gateway Forward requires calling next(request) at most once with a native Request.
// Traffic traverses Gateway egress and TLS without buffering the request or response stream.
export const makeGatewayNextUpstreamTransport = (
  continueToUpstream: GatewayMiddlewareNext,
  originalRequest: Request,
): UpstreamTransportShape => ({
  forward: ({ bodyOverride, headers, request }) => {
    const resolvedMethod = toHttpMethod(request.method)
    if (Option.isNone(resolvedMethod)) {
      return Effect.fail(
        makeUpstreamError.UpstreamMethodNotAllowed({
          reason: `HTTP method ${request.method} is not supported by proxy`,
        }),
      )
    }
    const sanitized = stripHopByHopHeaders(headers)
    const nativeHeaders = new globalThis.Headers(toStringHeaderEntries(sanitized))
    const body = resolveGatewayBody(resolvedMethod.value, bodyOverride, originalRequest)
    const init: RequestInit & { duplex?: 'half' } = Predicate.isNotNullish(body)
      ? { body, duplex: 'half', headers: nativeHeaders, method: resolvedMethod.value }
      : { headers: nativeHeaders, method: resolvedMethod.value }
    const forwarded = new Request(originalRequest.url, init)
    return Effect.tryPromise({
      catch: (cause) =>
        makeUpstreamError.UpstreamFailure({
          cause,
          message: 'Cloudflare Gateway next() forwarding failed',
        }),
      try: async () => {
        const response = await continueToUpstream(forwarded)
        return response
      },
    }).pipe(Effect.map((response) => HttpServerResponse.raw(response)))
  },
})
