import type { GatewayIdentity, GatewayMiddlewareContext } from '@cloudflare/zt-types'
import { Context, Effect, Layer, Predicate, String } from 'effect'

import { makeDomainProxyError } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'

const zeroLength = 0

export interface GatewayAuthShape {
  verifyAuthenticated: (expectedHostname: string) => Effect.Effect<void, DomainProxyError>
}

export class GatewayAuth extends Context.Service<GatewayAuth, GatewayAuthShape>()('auth-proxy/GatewayAuth') {}

export const GatewayAuthDeny: Layer.Layer<GatewayAuth> = Layer.succeed(GatewayAuth, {
  verifyAuthenticated: () =>
    Effect.fail(
      makeDomainProxyError.ProxyForbidden({
        reason: 'Proxy access requires Cloudflare Gateway and WARP authentication',
      }),
    ),
})

const hasNonEmptyString = (value: string | undefined): boolean =>
  Predicate.isString(value) && !String.isEmpty(String.trim(value))

const hasIdentityClaims = (identity: GatewayIdentity): boolean =>
  hasNonEmptyString(identity.email) ||
  hasNonEmptyString(identity.name) ||
  (Predicate.isNotNullish(identity.groups) && identity.groups.length > zeroLength) ||
  (Predicate.isNotNullish(identity.samlAttributes) && identity.samlAttributes.length > zeroLength) ||
  (Predicate.isNotNullish(identity.oidcClaims) && identity.oidcClaims.length > zeroLength)

export const makeGatewayAuthFromContext = (context: GatewayMiddlewareContext): GatewayAuthShape => ({
  verifyAuthenticated: (expectedHostname) =>
    Effect.gen(function* () {
      if (String.isEmpty(String.trim(context.accountId)) || String.isEmpty(String.trim(context.policyId))) {
        yield* Effect.fail(
          makeDomainProxyError.ProxyForbidden({
            reason: 'Cloudflare Gateway context is missing required account or policy metadata',
          }),
        )
      }
      const normalizedExpected = String.toLowerCase(String.trim(expectedHostname))
      const normalizedContextHost = String.toLowerCase(String.trim(context.host))
      if (String.isEmpty(normalizedContextHost) || normalizedContextHost !== normalizedExpected) {
        yield* Effect.fail(
          makeDomainProxyError.ProxyForbidden({
            reason: 'Cloudflare Gateway host does not match request URL host',
          }),
        )
      }
      if (Predicate.isNotNullish(context.sni)) {
        const normalizedSni = String.toLowerCase(String.trim(context.sni))
        if (!String.isEmpty(normalizedSni) && normalizedSni !== normalizedExpected) {
          yield* Effect.fail(
            makeDomainProxyError.ProxyForbidden({
              reason: 'Cloudflare Gateway TLS SNI does not match request URL host',
            }),
          )
        }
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
      if (Predicate.isNullish(identity) || !hasIdentityClaims(identity)) {
        yield* Effect.fail(
          makeDomainProxyError.ProxyForbidden({
            reason: 'Cloudflare WARP user identity is required for proxy access',
          }),
        )
      }
    }),
})
