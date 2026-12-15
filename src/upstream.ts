import type { GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { Context, Data, Effect, Layer, Option } from 'effect'
import { FetchHttpClient, Headers, HttpBody, HttpClient, HttpClientRequest, HttpServerResponse } from 'effect/http'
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

const denyDirectFetch = Effect.fail(
  makeUpstreamError.UpstreamForbidden({
    reason: 'Direct fetch upstream forwarding is disabled; use Cloudflare Gateway',
  }),
)

// Default fail-closed transport for direct fetch() invocations that have no Gateway next() binding.
export const UpstreamTransportDeny: Layer.Layer<UpstreamTransport> = Layer.succeed(UpstreamTransport, {
  forward: () => denyDirectFetch,
  forwardText: () => denyDirectFetch,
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

export const makeUpstreamTransportFromHttpClient: Effect.Effect<UpstreamTransportShape, never, HttpClient.HttpClient> =
  Effect.gen(function* () {
    const client = yield* HttpClient.HttpClient
    const forward = Effect.fn('UpstreamTransport.forward')(function* (options: ForwardOptions) {
      const method = yield* resolveMethod(options.request.method)
      return yield* executeOutgoing(client, buildStreamingOutgoingRequest(method, options), options.targetUrl)
    })
    const forwardText = Effect.fn('UpstreamTransport.forwardText')(function* (options: ForwardTextOptions) {
      const method = yield* resolveMethod(options.request.method)
      return yield* executeOutgoing(client, buildTextOutgoingRequest(method, options), options.targetUrl)
    })
    return { forward, forwardText }
  })

export const makeForwardViaHttpClient: Effect.Effect<
  (options: ForwardOptions) => Effect.Effect<HttpServerResponse.HttpServerResponse, UpstreamError>,
  never,
  HttpClient.HttpClient
> = Effect.map(makeUpstreamTransportFromHttpClient, (transport) => transport.forward)

export const forwardViaHttpClient = (
  options: ForwardOptions,
): Effect.Effect<HttpServerResponse.HttpServerResponse, UpstreamError, HttpClient.HttpClient> =>
  Effect.flatMap(makeUpstreamTransportFromHttpClient, (transport) => transport.forward(options))

export const forwardTextViaHttpClient = (
  options: ForwardTextOptions,
): Effect.Effect<HttpServerResponse.HttpServerResponse, UpstreamError, HttpClient.HttpClient> =>
  Effect.flatMap(makeUpstreamTransportFromHttpClient, (transport) => transport.forwardText(options))

export const UpstreamTransportFromHttpClient: Layer.Layer<UpstreamTransport, never, HttpClient.HttpClient> =
  Layer.effect(UpstreamTransport, makeUpstreamTransportFromHttpClient)

/*
 * Cloudflare Gateway Forward (`@cloudflare/zt-types`) requires calling `next(request: Request): Promise<Response>`.
 * Adapt `GatewayMiddlewareNext` into `FetchHttpClient.Fetch` at this single runtime boundary so Effect HttpClient
 * handles streaming, header sanitization, and body encoding uniformly.
 */
const makeGatewayNextFetch =
  (continueToUpstream: GatewayMiddlewareNext): typeof globalThis.fetch =>
  async (input, init) => {
    const request = new Request(input, init)
    const response = await continueToUpstream(request)
    return response
  }

export const makeGatewayNextUpstreamTransport = (continueToUpstream: GatewayMiddlewareNext): UpstreamTransportShape => {
  const gatewayFetch = makeGatewayNextFetch(continueToUpstream)
  return {
    forward: (options) =>
      forwardViaHttpClient(options).pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Provides per-request Gateway next() HttpClient boundary.
        Effect.provide(FetchHttpClient.layer),
        // oxlint-disable-next-line rules/no-effect-provide -- Scopes FetchHttpClient.Fetch strictly to Gateway next() without overriding global fetch.
        Effect.provideService(FetchHttpClient.Fetch, gatewayFetch),
      ),
    forwardText: (options) =>
      forwardTextViaHttpClient(options).pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Provides per-request Gateway next() HttpClient boundary.
        Effect.provide(FetchHttpClient.layer),
        // oxlint-disable-next-line rules/no-effect-provide -- Scopes FetchHttpClient.Fetch strictly to Gateway next() without overriding global fetch.
        Effect.provideService(FetchHttpClient.Fetch, gatewayFetch),
      ),
  }
}
