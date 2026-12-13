import { Context, Effect, Layer, Option, Result } from 'effect'
import { HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http'

import type { FateDbProxyEnv } from '#alchemy'

import { GatewayAuth } from './gateway-auth.ts'
import { makeDomainProxyError } from './proxy.ts'
import { makeUpstreamError } from './upstream.ts'

export type FateDbFetcher = Pick<FateDbProxyEnv['FATEDB'], 'fetch'>

export class FateDbBinding extends Context.Service<FateDbBinding, Option.Option<FateDbFetcher>>()(
  'auth-proxy/FateDbBinding',
) {}

export const makeFateDbBindingLayer = (fatedb: FateDbFetcher | undefined): Layer.Layer<FateDbBinding> =>
  Layer.succeed(FateDbBinding, Option.fromNullishOr(fatedb))

export const fatedbRoutes = [
  HttpRouter.route(
    '*',
    '/*',
    Effect.gen(function* () {
      const gatewayAuth = yield* GatewayAuth
      yield* gatewayAuth.verifyAuthenticated
      const fatedb = yield* FateDbBinding
      if (Option.isNone(fatedb)) {
        return yield* Effect.fail(makeDomainProxyError.ProxyConfigInvalid({ reason: 'FATEDB binding is unavailable' }))
      }
      const request = yield* HttpServerRequest.HttpServerRequest
      const webRequest = HttpServerRequest.toWebResult(request)
      if (Result.isFailure(webRequest)) {
        return yield* Effect.fail(makeDomainProxyError.ProxyConfigInvalid({ reason: 'Invalid FateDB request' }))
      }
      const response = yield* Effect.tryPromise({
        catch: (cause) =>
          makeUpstreamError.UpstreamFailure({ cause, message: 'FateDB service binding request failed' }),
        try: async () => {
          const upstream = await fatedb.value.fetch(webRequest.success)
          return upstream
        },
      })
      return HttpServerResponse.raw(response)
    }),
  ),
]
