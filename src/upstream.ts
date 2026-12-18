import type { GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { Context, Data, Effect, Layer, Option, Predicate } from 'effect'
import { Headers, HttpBody, HttpClient, HttpClientRequest, HttpServerResponse } from 'effect/http'
import type { FetchHttpClient, HttpMethod, HttpServerRequest } from 'effect/http'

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

export interface ForwardTextOptions extends ForwardOptions {
  bodyText: string
}

export interface UpstreamTransportShape {
  forward: (options: ForwardOptions) => Effect.Effect<HttpServerResponse.HttpServerResponse, UpstreamError>
  forwardText: (options: ForwardTextOptions) => Effect.Effect<HttpServerResponse.HttpServerResponse, UpstreamError>
}

export class UpstreamTransport extends Context.Service<UpstreamTransport, UpstreamTransportShape>()(
  'auth-proxy/UpstreamTransport',
) {}

export const GatewayNextFetch =
  Context.Service<Context.Service.Shape<typeof FetchHttpClient.Fetch>>('auth-proxy/GatewayNextFetch')

export const denyDirectGatewayFetch: Effect.Effect<never, UpstreamError> = Effect.fail(
  makeUpstreamError.UpstreamForbidden({
    reason: 'Direct fetch upstream forwarding is disabled; use Cloudflare Gateway',
  }),
)

// Default fail-closed transport for direct fetch() invocations that have no Gateway next() binding.
export const UpstreamTransportDeny: Layer.Layer<UpstreamTransport> = Layer.succeed(UpstreamTransport, {
  forward: () => denyDirectGatewayFetch,
  forwardText: () => denyDirectGatewayFetch,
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

const resolveMethod = (method: string): Effect.Effect<HttpMethod.HttpMethod, UpstreamError> => {
  const resolved = toHttpMethod(method)
  if (Option.isNone(resolved)) {
    return Effect.fail(
      makeUpstreamError.UpstreamMethodNotAllowed({
        reason: `HTTP method ${method} is not supported by proxy`,
      }),
    )
  }
  return Effect.succeed(resolved.value)
}

const executeOutgoing = (
  client: HttpClient.HttpClient,
  outgoing: HttpClientRequest.HttpClientRequest,
  targetUrl: URL,
): Effect.Effect<HttpServerResponse.HttpServerResponse, UpstreamError> =>
  client.execute(outgoing).pipe(
    Effect.mapError((cause) =>
      makeUpstreamError.UpstreamFailure({
        cause,
        message: `Upstream request to ${targetUrl.host} failed`,
      }),
    ),
    Effect.map((upstreamResponse) =>
      HttpServerResponse.stream(upstreamResponse.stream, {
        headers: stripHopByHopHeaders(upstreamResponse.headers),
        status: upstreamResponse.status,
      }),
    ),
  )

const buildStreamingOutgoingRequest = (
  method: HttpMethod.HttpMethod,
  { headers, request, targetUrl }: ForwardOptions,
): HttpClientRequest.HttpClientRequest => {
  const sanitized = stripHopByHopHeaders(headers)
  const body = methodHasBody(method) ? HttpBody.stream(request.stream, sanitized['content-type']) : HttpBody.empty
  return HttpClientRequest.make(method)(targetUrl.toString()).pipe(
    HttpClientRequest.setHeaders(sanitized),
    HttpClientRequest.setBody(body),
  )
}

const buildTextOutgoingRequest = (
  method: HttpMethod.HttpMethod,
  { bodyText, headers, targetUrl }: ForwardTextOptions,
): HttpClientRequest.HttpClientRequest => {
  const sanitized = stripHopByHopHeaders(headers)
  const contentType = sanitized['content-type'] ?? 'application/json'
  const headersWithoutContentLength = Headers.remove(sanitized, 'content-length')
  return HttpClientRequest.make(method)(targetUrl.toString()).pipe(
    HttpClientRequest.setHeaders(headersWithoutContentLength),
    HttpClientRequest.setBody(HttpBody.text(bodyText, contentType)),
  )
}

export const makeUpstreamTransportFromHttpClient = (client: HttpClient.HttpClient): UpstreamTransportShape => {
  const forward = Effect.fn('UpstreamTransport.forward')(function* (options: ForwardOptions) {
    const method = yield* resolveMethod(options.request.method)
    return yield* executeOutgoing(client, buildStreamingOutgoingRequest(method, options), options.targetUrl)
  })
  const forwardText = Effect.fn('UpstreamTransport.forwardText')(function* (options: ForwardTextOptions) {
    const method = yield* resolveMethod(options.request.method)
    return yield* executeOutgoing(client, buildTextOutgoingRequest(method, options), options.targetUrl)
  })
  return { forward, forwardText }
}

export const makeForwardViaHttpClient: Effect.Effect<
  (options: ForwardOptions) => Effect.Effect<HttpServerResponse.HttpServerResponse, UpstreamError>,
  never,
  HttpClient.HttpClient
> = Effect.map(HttpClient.HttpClient, (client) => makeUpstreamTransportFromHttpClient(client).forward)

export const forwardViaHttpClient = (
  options: ForwardOptions,
): Effect.Effect<HttpServerResponse.HttpServerResponse, UpstreamError, HttpClient.HttpClient> =>
  Effect.flatMap(HttpClient.HttpClient, (client) => makeUpstreamTransportFromHttpClient(client).forward(options))

export const forwardTextViaHttpClient = (
  options: ForwardTextOptions,
): Effect.Effect<HttpServerResponse.HttpServerResponse, UpstreamError, HttpClient.HttpClient> =>
  Effect.flatMap(HttpClient.HttpClient, (client) => makeUpstreamTransportFromHttpClient(client).forwardText(options))

export const UpstreamTransportFromHttpClient: Layer.Layer<UpstreamTransport, never, HttpClient.HttpClient> =
  Layer.effect(UpstreamTransport, Effect.map(HttpClient.HttpClient, makeUpstreamTransportFromHttpClient))

/*
 * Cloudflare Gateway Forward (`@cloudflare/zt-types`) requires calling `next(request: Request): Promise<Response>`
 * across a Workers RPC boundary where `AbortSignal` serialization is disabled (`DataCloneError`).
 * Adapt `GatewayMiddlewareNext` into `FetchHttpClient.Fetch` at this single boundary: honor pre-aborted signals,
 * detach `signal` on the forwarded `Request` so RPC serialization succeeds, and let `FetchHttpClient` handle
 * body encoding, streaming, `duplex`, `TransportError`, and `HttpClientResponse.fromWeb` uniformly.
 */
export const makeGatewayNextFetch =
  (continueToUpstream: GatewayMiddlewareNext): Context.Service.Shape<typeof FetchHttpClient.Fetch> =>
  async (input, init) => {
    if (Predicate.isNotNullish(init?.signal)) {
      init.signal.throwIfAborted()
    }
    // oxlint-disable-next-line unicorn/no-null -- Web Fetch API requires signal: null to detach an inherited AbortSignal even when input is a Request.
    const requestInit: RequestInit = Predicate.isNotNullish(init) ? { ...init, signal: null } : { signal: null }
    // oxlint-disable-next-line rules/no-web-http -- Cloudflare Gateway next() strictly requires a native Web Request instance.
    const request = new Request(input, requestInit)
    const response = await continueToUpstream(request)
    return response
  }
