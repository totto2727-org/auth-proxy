import type { GatewayMiddlewareContext } from '@cloudflare/zt-types'
import { Context, Effect, Layer, Predicate, String } from 'effect'

import { makeDomainProxyError } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'

export interface GatewayAuthShape {
  verifyAuthenticated: Effect.Effect<void, DomainProxyError>
}

export class GatewayAuth extends Context.Service<GatewayAuth, GatewayAuthShape>()('auth-proxy/GatewayAuth') {}

export const GatewayAuthDeny: Layer.Layer<GatewayAuth> = Layer.succeed(GatewayAuth, {
  verifyAuthenticated: Effect.fail(
    makeDomainProxyError.ProxyForbidden({
      reason: 'FateDB access requires Cloudflare Gateway and WARP authentication',
    }),
  ),
})

export const makeGatewayAuthFromContext = (context: GatewayMiddlewareContext): GatewayAuthShape => ({
  verifyAuthenticated: Effect.gen(function* () {
    if (String.isEmpty(String.trim(context.accountId)) || String.isEmpty(String.trim(context.policyId))) {
      yield* Effect.fail(
        makeDomainProxyError.ProxyForbidden({
          reason: 'Cloudflare Gateway context is missing required account or policy metadata',
        }),
      )
      return
    }
    const identity = yield* Effect.tryPromise({
      catch: () =>
        makeDomainProxyError.ProxyForbidden({
          reason: 'Failed to verify Cloudflare WARP identity',
        }),
      try: async () => {
        const resolved = await context.identity()
        return resolved
      },
    })
    if (Predicate.isNullish(identity)) {
      yield* Effect.fail(
        makeDomainProxyError.ProxyForbidden({
          reason: 'Cloudflare WARP user identity is required for FateDB access',
        }),
      )
    }
  }),
})
