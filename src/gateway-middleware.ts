import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { Effect, Layer, Predicate } from 'effect'
import { FetchHttpClient, HttpClient, HttpEffect, HttpRouter } from 'effect/http'

import { GitHubAppTokenProviderLive } from './github-app.ts'
import { makeGraphQLNodeOwnerResolver } from './github-proxy.ts'
import { AuthProxyRoutes, parseCsvList, ProxyRegistryLive } from './router.ts'
import type { AuthProxyRuntimeConfig } from './router.ts'
import { SecretStoreFromRawEnv } from './secrets.ts'
import { TursoDbTokenProviderLive } from './turso-token.ts'
import { UpstreamTransportFromGatewayNext } from './upstream.ts'

export interface WorkerEntrypointLike {
  env: Record<string, unknown>
}

export type WorkerEntrypointConstructor = abstract new (...args: never[]) => WorkerEntrypointLike

const readStringEnv = (env: Record<string, unknown>, key: string): string | undefined => {
  const value = env[key]
  return Predicate.isString(value) ? value : undefined
}

const configFromEnv = (env: Record<string, unknown>): AuthProxyRuntimeConfig => ({
  githubAllowedOwners: parseCsvList(readStringEnv(env, 'GITHUB_ALLOWED_OWNERS')),
  githubAllowedRepos: parseCsvList(readStringEnv(env, 'GITHUB_ALLOWED_REPOS')),
  monidHosts: parseCsvList(readStringEnv(env, 'MONID_HOSTS')),
  projektorHosts: parseCsvList(readStringEnv(env, 'PROJEKTOR_HOSTS')),
  requireMarkerForBrowserTraffic: readStringEnv(env, 'REQUIRE_MARKER_FOR_BROWSER_TRAFFIC') === 'true',
  tursoOrganizations: parseCsvList(readStringEnv(env, 'TURSO_ORGANIZATIONS')),
})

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
// This thin adapter bridges native Request/Response/next and Secrets Store env bindings into Effect HTTP.
export const handleGatewayRequest = async ({
  env,
  httpClientLayer = FetchHttpClient.layer,
  next,
  request,
}: HandleGatewayRequestInput): Promise<Response> => {
  const runtimeConfig = configFromEnv(env)
  const secretStoreLayer = SecretStoreFromRawEnv(env)
  const tokenDepsLayer = Layer.mergeAll(secretStoreLayer, httpClientLayer)
  const githubAppLayer = GitHubAppTokenProviderLive({
    allowedOwners: runtimeConfig.githubAllowedOwners,
  }).pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- GatewayMiddleware composition root wires Secrets Store and HttpClient into GitHub App provider.
    Layer.provide(tokenDepsLayer),
  )
  const tursoTokenLayer = TursoDbTokenProviderLive().pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- GatewayMiddleware composition root wires Secrets Store and HttpClient into Turso DB token provider.
    Layer.provide(tokenDepsLayer),
  )
  const tokenProvidersLayer = Layer.mergeAll(githubAppLayer, tursoTokenLayer)
  const transportLayer = UpstreamTransportFromGatewayNext(next, request)
  const handler = HttpEffect.toWebHandler(
    Effect.gen(function* () {
      const httpClient = yield* HttpClient.HttpClient
      const registryLayer = ProxyRegistryLive({
        ...runtimeConfig,
        resolveGraphQLNodeOwner: makeGraphQLNodeOwnerResolver(httpClient),
      }).pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- GatewayMiddleware composition root wires token providers into ProxyRegistry.
        Layer.provide(tokenProvidersLayer),
      )
      const routes = AuthProxyRoutes.pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- GatewayMiddleware composition root provides request-scoped proxy services to HttpRouter.
        HttpRouter.provideRequest(Layer.mergeAll(secretStoreLayer, registryLayer, transportLayer)),
      )
      const http = yield* HttpRouter.toHttpEffect(routes)
      return yield* http
    }).pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- GatewayMiddleware composition root provides HttpClient for GraphQL node owner lookups.
      Effect.provide(httpClientLayer),
    ),
  )
  const response = await handler(request)
  return response
}

export const makeGatewayMiddleware = (
  Base: WorkerEntrypointConstructor,
): abstract new (...args: never[]) => WorkerEntrypointLike & GatewayMiddlewareHandler =>
  class GatewayMiddleware extends Base {
    public async handle(
      request: Request,
      context: GatewayMiddlewareContext,
      next: GatewayMiddlewareNext,
    ): Promise<Response> {
      const response = await handleGatewayRequest({ context, env: this.env, next, request })
      return response
    }
  }
