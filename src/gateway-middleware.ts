import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { Effect, Layer } from 'effect'
import { FetchHttpClient, HttpClient, HttpEffect, HttpRouter } from 'effect/http'

import { configProviderLayerFromWorkerEnv, runtimeRoutingConfig } from './config.ts'
import { GitHubAppTokenProviderLive } from './github-app.ts'
import { makeGraphQLNodeOwnerResolver } from './github-proxy.ts'
import { AuthProxyRoutes, ProxyRegistryLive } from './router.ts'
import { TursoDbTokenProviderLive } from './turso-token.ts'
import { UpstreamTransportFromGatewayNext } from './upstream.ts'

export interface WorkerEntrypointLike {
  env: Record<string, unknown>
}

export type WorkerEntrypointConstructor = abstract new (...args: never[]) => WorkerEntrypointLike

export interface GatewayMiddlewareHandler {
  handle: (request: Request, context: GatewayMiddlewareContext, next: GatewayMiddlewareNext) => Promise<Response>
}

export interface HandleGatewayRequestInput {
  request: Request
  context: GatewayMiddlewareContext
  next: GatewayMiddlewareNext
  env: Record<string, unknown>
  httpClientLayer?: Layer.Layer<HttpClient.HttpClient> | undefined
}

// Cloudflare Gateway Forward invokes GatewayMiddleware.handle(request, context, next) directly.
// This thin adapter bridges native Request/Response/next and Worker env into Effect ConfigProvider + HttpRouter.
// oxlint-disable-next-line typescript/promise-function-async -- Adapter returns the Effect HttpEffect.toWebHandler Promise directly.
export const handleGatewayRequest = ({
  env,
  httpClientLayer = FetchHttpClient.layer,
  next,
  request,
}: HandleGatewayRequestInput): Promise<Response> => {
  const configLayer = configProviderLayerFromWorkerEnv(env)
  const transportLayer = UpstreamTransportFromGatewayNext(next, request)
  const rootLayer = Layer.mergeAll(configLayer, httpClientLayer)
  const handler = HttpEffect.toWebHandler(
    Effect.gen(function* () {
      const httpClient = yield* HttpClient.HttpClient
      const runtimeConfig = yield* runtimeRoutingConfig
      const githubAppLayer = GitHubAppTokenProviderLive({
        allowedOwners: runtimeConfig.githubAllowedOwners,
      }).pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- GatewayMiddleware composition root wires HttpClient into GitHub App provider.
        Layer.provide(httpClientLayer),
      )
      const tursoTokenLayer = TursoDbTokenProviderLive().pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- GatewayMiddleware composition root wires HttpClient into Turso DB token provider.
        Layer.provide(httpClientLayer),
      )
      const tokenProvidersLayer = Layer.mergeAll(githubAppLayer, tursoTokenLayer)
      const registryLayer = ProxyRegistryLive({
        ...runtimeConfig,
        resolveGraphQLNodeOwner: makeGraphQLNodeOwnerResolver(httpClient),
      }).pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- GatewayMiddleware composition root wires token providers into ProxyRegistry.
        Layer.provide(tokenProvidersLayer),
      )
      const requestLayer = Layer.mergeAll(configLayer, registryLayer, transportLayer)
      const routes = AuthProxyRoutes.pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- GatewayMiddleware composition root provides ConfigProvider, ProxyRegistry, and UpstreamTransport to HttpRouter.
        HttpRouter.provideRequest(requestLayer),
      )
      const http = yield* HttpRouter.toHttpEffect(routes)
      return yield* http
    }).pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- GatewayMiddleware composition root provides ConfigProvider and HttpClient.
      Effect.provide(rootLayer),
    ),
  )
  return handler(request)
}

export const makeGatewayMiddleware = (
  Base: WorkerEntrypointConstructor,
): abstract new (...args: never[]) => WorkerEntrypointLike & GatewayMiddlewareHandler =>
  class GatewayMiddleware extends Base {
    // oxlint-disable-next-line typescript/promise-function-async -- WorkerEntrypoint.handle returns the WebHandler Promise directly.
    public handle(request: Request, context: GatewayMiddlewareContext, next: GatewayMiddlewareNext): Promise<Response> {
      return handleGatewayRequest({ context, env: this.env, next, request })
    }
  }
