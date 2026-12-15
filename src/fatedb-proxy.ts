import { Context, Data, Effect, Option, Predicate } from 'effect'
import { HttpRouter, HttpServerRequest } from 'effect/http'
import type { FetchHttpClient } from 'effect/http'

import type { FateDbProxyEnv } from '#alchemy'

import { internalServiceBindingHeaderPolicy, sanitizeHeaders } from './headers.ts'
import { makeDomainProxyError, resolveTargetUrl } from './proxy.ts'
import { forwardViaHttpClient } from './upstream.ts'

export type FateDbFetcher = Pick<FateDbProxyEnv['FATEDB'], 'fetch'>

class FateDbBindingUnavailableError extends Data.TaggedError('FateDbBindingUnavailableError')<{
  message: string
}> {}

export const FateDbBinding = Context.Service<Option.Option<FateDbFetcher>>('auth-proxy/FateDbBinding')

export const makeFateDbFetch = (
  fatedb: FateDbFetcher | undefined,
): Context.Service.Shape<typeof FetchHttpClient.Fetch> => {
  if (Predicate.isNullish(fatedb)) {
    return async () => {
      await Promise.resolve()
      throw new FateDbBindingUnavailableError({ message: 'FATEDB binding is unavailable' })
    }
  }
  return async (input, init) => {
    const response = await fatedb.fetch(input, init)
    return response
  }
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
