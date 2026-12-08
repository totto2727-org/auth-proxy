import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { Effect, Layer } from 'effect'
import { FetchHttpClient, HttpClient, HttpEffect, HttpRouter } from 'effect/http'

import { configProviderLayerFromWorkerEnv, runtimeRoutingConfig } from './config.ts'
import { GitHubAppTokenProviderLive } from './github-app.ts'
import { makeGraphQLNodeOwnerResolver } from './github-proxy.ts'
import { AuthProxyRoutes, ProxyRegistryLive } from './router.ts'
import { TursoDbTokenProviderLive } from './turso-token.ts'
import { UpstreamTransportFromGatewayNext, UpstreamTransportFromHttpClient } from './upstream.ts'
import type { UpstreamTransport } from './upstream.ts'

export interface HandleGatewayRequestInput {
  request: Request
  context: GatewayMiddlewareContext
  next: GatewayMiddlewareNext
  env: Record<string, unknown>
  httpClientLayer?: Layer.Layer<HttpClient.HttpClient> | undefined
}

export interface HandleFetchRequestInput {
  request: Request
  env: Record<string, unknown>
  httpClientLayer?: Layer.Layer<HttpClient.HttpClient> | undefined
}

// oxlint-disable-next-line typescript/promise-function-async -- Adapter returns the Effect HttpEffect.toWebHandler Promise directly.
const runAuthProxyRequest = ({
  env,
  httpClientLayer,
  request,
  transportLayer,
}: {
  request: Request
  env: Record<string, unknown>
  httpClientLayer: Layer.Layer<HttpClient.HttpClient>
  transportLayer: Layer.Layer<UpstreamTransport>
}): Promise<Response> => {
  const configLayer = configProviderLayerFromWorkerEnv(env)
  const rootLayer = Layer.mergeAll(configLayer, httpClientLayer)
  const handler = HttpEffect.toWebHandler(
    Effect.gen(function* () {
      const httpClient = yield* HttpClient.HttpClient
      const runtimeConfig = yield* runtimeRoutingConfig
      const githubAppLayer = GitHubAppTokenProviderLive({
        allowedOwners: runtimeConfig.githubAllowedOwners,
      }).pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Worker adapter composition root wires HttpClient into GitHub App provider.
        Layer.provide(httpClientLayer),
      )
      const tursoTokenLayer = TursoDbTokenProviderLive().pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Worker adapter composition root wires HttpClient into Turso DB token provider.
        Layer.provide(httpClientLayer),
      )
      const tokenProvidersLayer = Layer.mergeAll(githubAppLayer, tursoTokenLayer)
      const registryLayer = ProxyRegistryLive({
        ...runtimeConfig,
        resolveGraphQLNodeOwner: makeGraphQLNodeOwnerResolver(httpClient),
      }).pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Worker adapter composition root wires token providers into ProxyRegistry.
        Layer.provide(tokenProvidersLayer),
      )
      const requestLayer = Layer.mergeAll(configLayer, registryLayer, transportLayer)
      const routes = AuthProxyRoutes.pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Worker adapter composition root provides ConfigProvider, ProxyRegistry, and UpstreamTransport to HttpRouter.
        HttpRouter.provideRequest(requestLayer),
      )
      const http = yield* HttpRouter.toHttpEffect(routes)
      return yield* http
    }).pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Worker adapter composition root provides ConfigProvider and HttpClient.
      Effect.provide(rootLayer),
    ),
  )
  return handler(request)
}

// Cloudflare Gateway Forward invokes GatewayMiddleware.handle(request, context, next) directly.
// This thin adapter bridges native Request/Response/next and Worker env into Effect ConfigProvider + HttpRouter.
// oxlint-disable-next-line typescript/promise-function-async -- Adapter returns the Effect HttpEffect.toWebHandler Promise directly.
export const handleGatewayRequest = ({
  env,
  httpClientLayer = FetchHttpClient.layer,
  next,
  request,
}: HandleGatewayRequestInput): Promise<Response> =>
  runAuthProxyRequest({
    env,
    httpClientLayer,
    request,
    transportLayer: UpstreamTransportFromGatewayNext(next, request),
  })

// Standard Worker fetch entrypoint adapter for direct HTTP requests (e.g. /_health).
// oxlint-disable-next-line typescript/promise-function-async -- Adapter returns the Effect HttpEffect.toWebHandler Promise directly.
export const handleFetchRequest = ({
  env,
  httpClientLayer = FetchHttpClient.layer,
  request,
}: HandleFetchRequestInput): Promise<Response> =>
  runAuthProxyRequest({
    env,
    httpClientLayer,
    request,
    transportLayer: UpstreamTransportFromHttpClient.pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Worker fetch adapter wires FetchHttpClient into UpstreamTransport.
      Layer.provide(httpClientLayer),
    ),
  })
