import { Context, Effect, Option, Predicate } from 'effect'
import { HttpRouter, HttpServerRequest } from 'effect/http'
import type { HttpServerResponse } from 'effect/http'

import type { FateDbProxyEnv } from '#alchemy'

import { internalServiceBindingHeaderPolicy, sanitizeHeaders } from './headers.ts'
import { makeDomainProxyError, resolveTargetUrl } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'
import { makeUpstreamTransportFromHttpClient, makeWebTransportHttpClient } from './upstream.ts'
import type { ForwardOptions, UpstreamError } from './upstream.ts'

export type FateDbFetcher = Pick<FateDbProxyEnv['FATEDB'], 'fetch'>

export interface FateDbTransportShape {
  forward: (
    options: ForwardOptions,
  ) => Effect.Effect<HttpServerResponse.HttpServerResponse, DomainProxyError | UpstreamError>
}

export class FateDbTransport extends Context.Service<FateDbTransport, FateDbTransportShape>()(
  'auth-proxy/FateDbTransport',
) {}

export const makeFateDbTransport = (fatedb: FateDbFetcher | undefined): FateDbTransportShape => {
  if (Predicate.isNullish(fatedb)) {
    return {
      forward: () => Effect.fail(makeDomainProxyError.ProxyConfigInvalid({ reason: 'FATEDB binding is unavailable' })),
    }
  }
  const transport = makeUpstreamTransportFromHttpClient(
    makeWebTransportHttpClient(async (url, init) => {
      const response = await fatedb.fetch(url, init)
      return response
    }),
  )
  return { forward: transport.forward }
}

export const fatedbRoutes = [
  HttpRouter.route(
    '*',
    '/*',
    Effect.gen(function* () {
      const request = yield* HttpServerRequest.HttpServerRequest
      const targetUrl = resolveTargetUrl(request)
      if (Option.isNone(targetUrl)) {
        return yield* Effect.fail(makeDomainProxyError.ProxyConfigInvalid({ reason: 'Invalid FateDB request' }))
      }
      const headers = sanitizeHeaders(request.headers, internalServiceBindingHeaderPolicy)
      const transport = yield* FateDbTransport
      return yield* transport.forward({
        headers,
        request,
        targetUrl: targetUrl.value,
      })
    }),
  ),
]
