import type { GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { Array, Context, Data, Effect, Layer, Predicate, Record, Result } from 'effect'
import { Headers, HttpBody, HttpClient, HttpClientRequest, HttpServerResponse } from 'effect/http'
import type { HttpMethod, HttpServerRequest } from 'effect/http'

export type UpstreamError = Data.TaggedEnum<{
  UpstreamFailure: {
    message: string
    cause: unknown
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

const methodHasBody = (method: string): boolean => method !== 'GET' && method !== 'HEAD'

const hopByHopHeaders: string[] = [
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]

export const stripHopByHopHeaders = (headers: Headers.Headers): Headers.Headers =>
  Array.reduce(hopByHopHeaders, headers, (acc, key) => Headers.remove(acc, key))

const toHttpMethod = (method: string): HttpMethod.HttpMethod => {
  if (method === 'GET') {
    return 'GET'
  }
  if (method === 'POST') {
    return 'POST'
  }
  if (method === 'PUT') {
    return 'PUT'
  }
  if (method === 'DELETE') {
    return 'DELETE'
  }
  if (method === 'PATCH') {
    return 'PATCH'
  }
  if (method === 'HEAD') {
    return 'HEAD'
  }
  if (method === 'OPTIONS') {
    return 'OPTIONS'
  }
  return 'GET'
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

export const forwardViaHttpClient = ({
  bodyOverride,
  headers,
  request,
  targetUrl,
}: ForwardOptions): Effect.Effect<HttpServerResponse.HttpServerResponse, UpstreamError, HttpClient.HttpClient> =>
  Effect.gen(function* () {
    const client = yield* HttpClient.HttpClient
    const sanitized = stripHopByHopHeaders(headers)
    const outgoing = HttpClientRequest.make(toHttpMethod(request.method))(targetUrl.toString()).pipe(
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

export const UpstreamTransportFromHttpClient: Layer.Layer<UpstreamTransport, never, HttpClient.HttpClient> =
  Layer.effect(
    UpstreamTransport,
    Effect.gen(function* () {
      const client = yield* HttpClient.HttpClient
      return {
        forward: (options) =>
          forwardViaHttpClient(options).pipe(
            // oxlint-disable-next-line rules/no-effect-provide -- Adapter closes over HttpClient captured at layer construction.
            Effect.provideService(HttpClient.HttpClient, client),
          ),
      }
    }),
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
    const sanitized = stripHopByHopHeaders(headers)
    const nativeHeaders = new globalThis.Headers(toStringHeaderEntries(sanitized))
    const body = resolveGatewayBody(request.method, bodyOverride, originalRequest)
    const init: RequestInit & { duplex?: 'half' } = Predicate.isNotNullish(body)
      ? { body, duplex: 'half', headers: nativeHeaders, method: request.method }
      : { headers: nativeHeaders, method: request.method }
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
