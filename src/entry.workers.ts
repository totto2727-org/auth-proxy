import * as Cloudflare from '@alchemy.run/cloudflare'
import { WorkerEnvironment } from '@alchemy.run/cloudflare/Workers'
import { Config, Effect, Layer, Redacted } from 'effect'
import { FetchHttpClient, HttpClient, HttpRouter } from 'effect/http'

import { configProviderLayerFromWorkerEnv, runtimeRoutingConfig } from './config.ts'
import type { SecretName } from './config.ts'
import { GitHubAppTokenProviderLive } from './github-app.ts'
import { makeGraphQLNodeOwnerResolver } from './github-proxy.ts'
import { AuthProxyRoutes, ProxyRegistryLive } from './router.ts'
import { TursoDbTokenProviderLive } from './turso-token.ts'
import { UpstreamTransportFromHttpClient } from './upstream.ts'

export class Worker extends Cloudflare.Worker<Worker, Cloudflare.WorkerShape>()('auth-proxy') {}

const emptySecret = Redacted.make('')

// Alchemy binds Config.Redacted reads as Cloudflare Worker secret_text bindings, not build-time defines.
const bindWorkerSecret = (name: SecretName): Config.Config<Redacted.Redacted> =>
  Config.Redacted(name).pipe(Config.withDefault(emptySecret))

// oxlint-disable-next-line import/no-default-export -- Alchemy Worker entrypoint requires default export.
export default Worker.make(
  {
    compatibility: { date: '2026-09-25', flags: ['nodejs_compat'] },
    main: import.meta.url,
    name: 'auth-proxy',
    // oxlint-disable-next-line rules/no-empty-object -- Alchemy Worker options enable the default Vite bundler with an empty config object.
    vite: {},
  },
  Effect.gen(function* () {
    const boundSecrets: Record<string, Redacted.Redacted> = {
      CLOUDFLARE_BROWSER_RUN_TOKEN: yield* bindWorkerSecret('CLOUDFLARE_BROWSER_RUN_TOKEN'),
      CONTEXT7_API_KEY: yield* bindWorkerSecret('CONTEXT7_API_KEY'),
      GITHUB_APP_ID: yield* bindWorkerSecret('GITHUB_APP_ID'),
      GITHUB_APP_PRIVATE_KEY: yield* bindWorkerSecret('GITHUB_APP_PRIVATE_KEY'),
      GITHUB_READ_ALL_TOKEN: yield* bindWorkerSecret('GITHUB_READ_ALL_TOKEN'),
      MONID_API_KEY: yield* bindWorkerSecret('MONID_API_KEY'),
      PROJEKTOR_API_TOKEN: yield* bindWorkerSecret('PROJEKTOR_API_TOKEN'),
      TURSO_API_TOKEN: yield* bindWorkerSecret('TURSO_API_TOKEN'),
    }
    const workerEnv = yield* WorkerEnvironment

    return {
      fetch: Effect.gen(function* () {
        const configLayer = configProviderLayerFromWorkerEnv({
          ...(workerEnv as Record<string, unknown>),
          ...boundSecrets,
        })
        const httpClientLayer = FetchHttpClient.layer
        const runtimeConfig = yield* runtimeRoutingConfig.pipe(
          // oxlint-disable-next-line rules/no-effect-provide -- Worker fetch composition root decodes runtime routing config from Worker env ConfigProvider.
          Effect.provide(configLayer),
        )
        const httpClient = yield* Effect.gen(function* () {
          return yield* HttpClient.HttpClient
        }).pipe(
          // oxlint-disable-next-line rules/no-effect-provide -- Worker fetch composition root resolves FetchHttpClient for GraphQL node owner lookups.
          Effect.provide(httpClientLayer),
        )
        const githubAppLayer = GitHubAppTokenProviderLive({
          allowedOwners: runtimeConfig.githubAllowedOwners,
        }).pipe(
          // oxlint-disable-next-line rules/no-effect-provide -- Worker fetch composition root wires HttpClient into GitHub App provider.
          Layer.provide(httpClientLayer),
        )
        const tursoTokenLayer = TursoDbTokenProviderLive().pipe(
          // oxlint-disable-next-line rules/no-effect-provide -- Worker fetch composition root wires HttpClient into Turso DB token provider.
          Layer.provide(httpClientLayer),
        )
        const registryLayer = ProxyRegistryLive({
          ...runtimeConfig,
          resolveGraphQLNodeOwner: makeGraphQLNodeOwnerResolver(httpClient),
        }).pipe(
          // oxlint-disable-next-line rules/no-effect-provide -- Worker fetch composition root wires GitHub App and Turso token providers into ProxyRegistry.
          Layer.provide(Layer.mergeAll(githubAppLayer, tursoTokenLayer)),
        )
        const transportLayer = UpstreamTransportFromHttpClient.pipe(
          // oxlint-disable-next-line rules/no-effect-provide -- Worker fetch composition root wires FetchHttpClient into UpstreamTransport.
          Layer.provide(httpClientLayer),
        )
        const routes = AuthProxyRoutes.pipe(
          // oxlint-disable-next-line rules/no-effect-provide -- Worker fetch composition root provides ConfigProvider, ProxyRegistry, and UpstreamTransport to HttpRouter.
          HttpRouter.provideRequest(Layer.mergeAll(configLayer, registryLayer, transportLayer)),
        )
        const http = yield* HttpRouter.toHttpEffect(routes)
        return yield* http
      }).pipe(Effect.orDie),
    }
  }),
)
