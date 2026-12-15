import { Context, Effect, Layer, Option } from 'effect'
import { HttpRouter, HttpServerRequest } from 'effect/http'
import type { FetchHttpClient } from 'effect/http'

import type { FateDbProxyEnv } from '#alchemy'

import { internalServiceBindingHeaderPolicy, sanitizeHeaders } from './headers.ts'
import { makeDomainProxyError, resolveTargetUrl } from './proxy.ts'
import { forwardViaHttpClient } from './upstream.ts'

export type FateDbFetcher = Pick<FateDbProxyEnv['FATEDB'], 'fetch'>

export class FateDbBinding extends Context.Service<FateDbBinding, Option.Option<FateDbFetcher>>()(
  'auth-proxy/FateDbBinding',
) {}

export const makeFateDbBindingLayer = (fatedb: FateDbFetcher | undefined): Layer.Layer<FateDbBinding> =>
  Layer.succeed(FateDbBinding, Option.fromNullishOr(fatedb))

export const makeFateDbFetch =
  (fatedb: FateDbFetcher): Context.Service.Shape<typeof FetchHttpClient.Fetch> =>
  async (input, init) => {
    const response = await fatedb.fetch(input, init)
    return response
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
      const targetUrl = resolveTargetUrl(request)
      if (Option.isNone(targetUrl)) {
        return yield* Effect.fail(makeDomainProxyError.ProxyConfigInvalid({ reason: 'Invalid FateDB request' }))
      }
      const headers = sanitizeHeaders(request.headers, internalServiceBindingHeaderPolicy)
      return yield* forwardViaHttpClient({
        headers,
        request,
        targetUrl: targetUrl.value,
      })
    }),
  ),
]
