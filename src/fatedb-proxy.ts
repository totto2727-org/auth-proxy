import { Context, Effect, Layer, Option, Predicate, Result } from 'effect'
import { HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http'
import type { Headers } from 'effect/http'

import type { FateDbProxyEnv } from '#alchemy'

import { internalServiceBindingHeaderPolicy, sanitizeHeaders } from './headers.ts'
import { makeDomainProxyError } from './proxy.ts'
import { makeUpstreamError } from './upstream.ts'

export type FateDbFetcher = Pick<FateDbProxyEnv['FATEDB'], 'fetch'>

export class FateDbBinding extends Context.Service<FateDbBinding, Option.Option<FateDbFetcher>>()(
  'auth-proxy/FateDbBinding',
) {}

export const makeFateDbBindingLayer = (fatedb: FateDbFetcher | undefined): Layer.Layer<FateDbBinding> =>
  Layer.succeed(FateDbBinding, Option.fromNullishOr(fatedb))

const methodHasBody = (method: string): boolean => method !== 'GET' && method !== 'HEAD'

const buildSanitizedFateDbRequest = (source: Request, rawHeaders: Headers.Headers): Request => {
  const headers = sanitizeHeaders(rawHeaders, internalServiceBindingHeaderPolicy)
  const body = methodHasBody(source.method) ? (source.body ?? undefined) : undefined
  const init: RequestInit & { duplex?: 'half' } = Predicate.isNotNullish(body)
    ? { body, duplex: 'half', headers, method: source.method }
    : { headers, method: source.method }
  return new Request(source.url, init)
}

export const fatedbRoutes = [
  HttpRouter.route(
    '*',
    '/*',
    Effect.gen(function* () {
      const fatedb = yield* FateDbBinding
      if (Option.isNone(fatedb)) {
        return yield* Effect.fail(makeDomainProxyError.ProxyConfigInvalid({ reason: 'FATEDB binding is unavailable' }))
      }
      const request = yield* HttpServerRequest.HttpServerRequest
      const webRequest = HttpServerRequest.toWebResult(request)
      if (Result.isFailure(webRequest)) {
        return yield* Effect.fail(makeDomainProxyError.ProxyConfigInvalid({ reason: 'Invalid FateDB request' }))
      }
      const sanitizedRequest = buildSanitizedFateDbRequest(webRequest.success, request.headers)
      const response = yield* Effect.tryPromise({
        catch: (cause) =>
          makeUpstreamError.UpstreamFailure({ cause, message: 'FateDB service binding request failed' }),
        try: async () => {
          const upstream = await fatedb.value.fetch(sanitizedRequest)
          return upstream
        },
      })
      return HttpServerResponse.raw(response)
    }),
  ),
]
