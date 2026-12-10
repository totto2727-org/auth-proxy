import { Array, Context, Effect, Layer, Option, Predicate, Record, Result } from 'effect'
import { HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http'

import { GatewayAuth } from './gateway-auth.ts'
import { httpStatusBadGateway } from './http-status.ts'
import { makeDomainProxyError, resolveTargetUrl } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'
import { makeUpstreamError, stripHopByHopHeaders } from './upstream.ts'
import type { UpstreamError } from './upstream.ts'

export interface FateDbFetcher {
  fetch: (request: Request) => Promise<Response>
}

export interface FateDbServiceShape {
  forward: (
    request: HttpServerRequest.HttpServerRequest,
  ) => Effect.Effect<HttpServerResponse.HttpServerResponse, DomainProxyError | UpstreamError>
}

export class FateDbService extends Context.Service<FateDbService, FateDbServiceShape>()('auth-proxy/FateDbService') {}

const toStringHeaderEntries = (headers: HttpServerRequest.HttpServerRequest['headers']): [string, string][] =>
  Array.filterMap(Record.toEntries(headers), ([key, value]) =>
    Predicate.isString(value) ? Result.succeed([key, value] as [string, string]) : Result.failVoid,
  )

const extractFateDbFetcher = (env: object): Option.Option<FateDbFetcher> => {
  const candidate: unknown = Reflect.get(env, 'FATEDB')
  if (!Predicate.isObject(candidate)) {
    return Option.none()
  }
  const fetchFn: unknown = Reflect.get(candidate, 'fetch')
  if (!Predicate.isFunction(fetchFn)) {
    return Option.none()
  }
  return Option.some({
    fetch: async (request: Request): Promise<Response> => {
      const result: unknown = await Reflect.apply(fetchFn, candidate, [request])
      if (result instanceof Response) {
        return result
      }
      return new Response('Invalid FateDB service binding response', { status: httpStatusBadGateway })
    },
  })
}

const buildServiceBindingRequest = (request: HttpServerRequest.HttpServerRequest, targetUrl: URL): Request => {
  const sanitized = stripHopByHopHeaders(request.headers)
  const nativeHeaders = new globalThis.Headers(toStringHeaderEntries(sanitized))
  const webResult = HttpServerRequest.toWebResult(request)
  const rawBody =
    request.method !== 'GET' && request.method !== 'HEAD' && Result.isSuccess(webResult)
      ? (webResult.success.body ?? undefined)
      : undefined
  const init: RequestInit & { duplex?: 'half' } = Predicate.isNotNullish(rawBody)
    ? { body: rawBody, duplex: 'half', headers: nativeHeaders, method: request.method }
    : { headers: nativeHeaders, method: request.method }
  return new Request(targetUrl.toString(), init)
}

export const makeFateDbServiceLayerFromEnv = (env: object): Layer.Layer<FateDbService> => {
  const binding = extractFateDbFetcher(env)

  return Layer.succeed(FateDbService, {
    forward: (request) =>
      Effect.gen(function* () {
        if (Option.isNone(binding)) {
          return yield* Effect.fail(
            makeDomainProxyError.ProxyConfigInvalid({
              reason: 'FATEDB service binding is unavailable',
            }),
          )
        }
        const targetUrl = resolveTargetUrl(request)
        if (Option.isNone(targetUrl)) {
          return yield* Effect.fail(makeDomainProxyError.ProxyConfigInvalid({ reason: 'Missing FateDB target URL' }))
        }
        const forwarded = buildServiceBindingRequest(request, targetUrl.value)
        const response = yield* Effect.tryPromise({
          catch: (cause) =>
            makeUpstreamError.UpstreamFailure({
              cause,
              message: 'FateDB service binding request failed',
            }),
          try: async () => {
            const upstream = await binding.value.fetch(forwarded)
            return upstream
          },
        })
        return HttpServerResponse.raw(response)
      }),
  })
}

export const fatedbRoutes = [
  HttpRouter.route(
    '*',
    '/*',
    Effect.gen(function* () {
      const gatewayAuth = yield* GatewayAuth
      yield* gatewayAuth.verifyAuthenticated
      const request = yield* HttpServerRequest.HttpServerRequest
      const fatedb = yield* FateDbService
      return yield* fatedb.forward(request)
    }),
  ),
]
