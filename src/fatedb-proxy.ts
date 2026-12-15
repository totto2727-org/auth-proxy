import { Effect, Option } from 'effect'
import type { Context } from 'effect'
import { HttpRouter, HttpServerRequest } from 'effect/http'
import type { FetchHttpClient } from 'effect/http'

import type { FateDbProxyEnv } from '#alchemy'

import { internalServiceBindingHeaderPolicy, sanitizeHeaders } from './headers.ts'
import { makeDomainProxyError, resolveTargetUrl } from './proxy.ts'
import { forwardViaHttpClient } from './upstream.ts'

export type FateDbFetcher = Pick<FateDbProxyEnv['FATEDB'], 'fetch'>

export const makeFateDbFetch =
  (fatedb: FateDbFetcher): Context.Service.Shape<typeof FetchHttpClient.Fetch> =>
  async (input, init) =>
    fatedb.fetch(input, init)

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
      return yield* forwardViaHttpClient({
        headers,
        request,
        targetUrl: targetUrl.value,
      })
    }),
  ),
]
