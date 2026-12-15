import { Context, Effect, Layer, Option } from 'effect'
import { FetchHttpClient, HttpRouter, HttpServerRequest } from 'effect/http'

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

const makeFateDbFetch =
  (fatedb: FateDbFetcher): typeof globalThis.fetch =>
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
      }).pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Provides per-request FATEDB Service Binding HttpClient boundary.
        Effect.provide(FetchHttpClient.layer),
        // oxlint-disable-next-line rules/no-effect-provide -- Scopes FetchHttpClient.Fetch to the per-request Cloudflare FATEDB Service Binding.
        Effect.provideService(FetchHttpClient.Fetch, makeFateDbFetch(fatedb.value)),
      )
    }),
  ),
]
