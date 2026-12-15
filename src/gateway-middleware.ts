import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { Context, Effect, Layer, Predicate } from 'effect'
import { FetchHttpClient, HttpClient } from 'effect/http'
import type { HttpServerResponse } from 'effect/http'

import { GatewayAuth, makeGatewayAuthFromContext } from './gateway-auth.ts'
import {
  denyDirectGatewayFetch,
  GatewayNextFetch,
  makeGatewayNextFetch,
  makeUpstreamTransportFromHttpClient,
  UpstreamTransport,
} from './upstream.ts'
import type { UpstreamError, UpstreamTransportShape } from './upstream.ts'

export interface GatewayRequestInput<Env> {
  context: GatewayMiddlewareContext
  env: Env
  next: GatewayMiddlewareNext
  request: Request
}

export interface AuthProxyRuntime<Env> {
  handleGateway: (input: GatewayRequestInput<Env>) => Promise<Response>
  handleFetch: (request: Request, env: Env) => Promise<Response>
  dispose: () => Promise<void>
}

export interface ManagedWebHandler<EnvServices> {
  dispose: () => Promise<void>
  handler: (request: Request, context: Context.Context<EnvServices>) => Promise<Response>
}

/*
 * Composition-root layer that binds per-request `GatewayNextFetch` onto `FetchHttpClient.Fetch` strictly for
 * `UpstreamTransport` calls so outbound `HttpClient` calls (GitHub API / App tokens) stay isolated on global fetch.
 * Direct `fetch()` requests without `GatewayNextFetch` in Context fail closed with 403.
 */
export const UpstreamTransportFromGatewayNext: Layer.Layer<UpstreamTransport, never, HttpClient.HttpClient> =
  Layer.effect(
    UpstreamTransport,
    Effect.gen(function* () {
      const baseClient = yield* HttpClient.HttpClient
      const runWithGatewayNext = (
        execute: (
          transport: UpstreamTransportShape,
        ) => Effect.Effect<HttpServerResponse.HttpServerResponse, UpstreamError>,
      ): Effect.Effect<HttpServerResponse.HttpServerResponse, UpstreamError> =>
        Effect.contextWith((context: Context.Context<never>) => {
          const gatewayFetch = Context.getOrUndefined(context, GatewayNextFetch)
          if (Predicate.isNullish(gatewayFetch)) {
            return denyDirectGatewayFetch
          }
          const gatewayClient = HttpClient.transformResponse(
            baseClient,
            // oxlint-disable-next-line rules/no-effect-provide -- Composition root scopes per-request GatewayNextFetch strictly to FetchHttpClient.Fetch for UpstreamTransport.
            Effect.updateContext((ctx: Context.Context<never>) =>
              Context.add(ctx, FetchHttpClient.Fetch, gatewayFetch),
            ),
          )
          return execute(makeUpstreamTransportFromHttpClient(gatewayClient))
        })
      return {
        forward: (options) => runWithGatewayNext((transport) => transport.forward(options)),
        forwardText: (options) => runWithGatewayNext((transport) => transport.forwardText(options)),
      }
    }),
  )

// Injects per-request env services and Gateway bindings into each request's Context without caching env across requests.
export const createGatewayRuntime = <Env, EnvServices>(
  webHandler: ManagedWebHandler<EnvServices>,
  buildEnvContext: (env: Env) => Context.Context<EnvServices>,
): AuthProxyRuntime<Env> => ({
  dispose: webHandler.dispose,
  handleFetch: async (request, env) => {
    const response = await webHandler.handler(request, buildEnvContext(env))
    return response
  },
  handleGateway: async ({ context, env, next, request }) => {
    const requestContext = buildEnvContext(env).pipe(
      Context.add(GatewayNextFetch, makeGatewayNextFetch(next)),
      Context.add(GatewayAuth, makeGatewayAuthFromContext(context)),
    )
    const response = await webHandler.handler(request, requestContext)
    return response
  },
})
