import { Array, Context, Effect, Layer, Option, Predicate, Record, Result } from 'effect'
import { HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http'

import { GatewayAuth } from './gateway-auth.ts'
import { makeDomainProxyError, resolveTargetUrl } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'
import { makeUpstreamError, stripHopByHopHeaders } from './upstream.ts'
import type { UpstreamError } from './upstream.ts'

export type FateDbBinding = Pick<Cloudflare.Env['FATEDB'], 'fetch'>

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

export const makeFateDbServiceLayer = (fatedb: FateDbBinding | undefined): Layer.Layer<FateDbService> =>
  Layer.succeed(FateDbService, {
    forward: (request) =>
      Effect.gen(function* () {
        if (Predicate.isNullish(fatedb)) {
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
            const upstream = await fatedb.fetch(forwarded)
            return upstream
          },
        })
        return HttpServerResponse.raw(response)
      }),
  })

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
