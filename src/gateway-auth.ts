import type { GatewayIdentity, GatewayMiddlewareContext } from '@cloudflare/zt-types'
import { Array, Context, Effect, Layer, Predicate, String } from 'effect'
import { HttpMiddleware } from 'effect/http'
import type { HttpServerRequest, HttpServerResponse } from 'effect/http'

import { makeDomainProxyError } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'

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

const hasNonEmptyArray = (value: unknown): boolean => Array.isArray(value) && Array.isReadonlyArrayNonEmpty(value)

const hasIdentityClaims = (identity: GatewayIdentity): boolean =>
  hasNonEmptyString(identity.email) ||
  hasNonEmptyString(identity.name) ||
  hasNonEmptyArray(identity.groups) ||
  hasNonEmptyArray(identity.samlAttributes) ||
  hasNonEmptyArray(identity.oidcClaims)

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

export const requireGatewayAuthMiddleware = (
  expectedHostname: string,
): (<E, R>(
  app: Effect.Effect<HttpServerResponse.HttpServerResponse, E, R | HttpServerRequest.HttpServerRequest>,
) => Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  E | DomainProxyError,
  R | GatewayAuth | HttpServerRequest.HttpServerRequest
>) =>
  HttpMiddleware.make((app) =>
    Effect.gen(function* () {
      const gatewayAuth = yield* GatewayAuth
      yield* gatewayAuth.verifyAuthenticated(expectedHostname)
      return yield* app
    }),
  )
