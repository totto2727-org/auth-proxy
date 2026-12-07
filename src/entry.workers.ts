import * as Cloudflare from '@alchemy.run/cloudflare'
import { RuntimeContext } from 'alchemy/RuntimeContext'
import { Config, Effect, Layer, Redacted } from 'effect'
import { FetchHttpClient, HttpClient, HttpRouter } from 'effect/http'

import { GitHubAppTokenProviderLive } from './github-app.ts'
import { makeGraphQLNodeOwnerResolver } from './github-proxy.ts'
import { AuthProxyRoutes, parseCsvList, ProxyRegistryLive } from './router.ts'
import { SecretStoreFromBindings, secretsStoreName } from './secrets.ts'
import type { SecretBindings, SecretName } from './secrets.ts'
import { TursoDbTokenProviderLive } from './turso-token.ts'
import { UpstreamTransportFromHttpClient } from './upstream.ts'

export class Worker extends Cloudflare.Worker<Worker, Cloudflare.WorkerShape>()('auth-proxy') {}

const emptySecret = Redacted.make('')

const optionalSecretConfig = (name: SecretName): Config.Config<Redacted.Redacted> =>
  Config.Redacted(name).pipe(Config.withDefault(emptySecret))

// oxlint-disable-next-line import/no-default-export -- Alchemy Worker entrypoint requires default export.
export default Worker.make(
  {
    compatibility: { date: '2026-09-25', flags: ['nodejs_compat'] },
    main: import.meta.url,
    // oxlint-disable-next-line rules/no-empty-object -- Alchemy Worker options enable the default Vite bundler with an empty config object.
    vite: {},
  },
  Effect.gen(function* () {
    const store = yield* Cloudflare.SecretsStore.Store(secretsStoreName, {
      adopt: true,
      name: secretsStoreName,
    })

    const bindSecret = Effect.fn(function* (name: SecretName) {
      const value = yield* optionalSecretConfig(name)
      const resource = yield* Cloudflare.SecretsStore.Secret(name, {
        name,
        store,
        value,
      })
      return yield* Cloudflare.SecretsStore.ReadSecret(resource).pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Worker composition root attaches the Alchemy Secrets Store binding provider.
        Effect.provide(Cloudflare.SecretsStore.ReadSecretBinding),
      )
    })

    const bindings: SecretBindings = {
      CLOUDFLARE_BROWSER_RUN_TOKEN: yield* bindSecret('CLOUDFLARE_BROWSER_RUN_TOKEN'),
      CONTEXT7_API_KEY: yield* bindSecret('CONTEXT7_API_KEY'),
      GITHUB_APP_ID: yield* bindSecret('GITHUB_APP_ID'),
      GITHUB_APP_PRIVATE_KEY: yield* bindSecret('GITHUB_APP_PRIVATE_KEY'),
      GITHUB_READ_ALL_TOKEN: yield* bindSecret('GITHUB_READ_ALL_TOKEN'),
      MONID_API_KEY: yield* bindSecret('MONID_API_KEY'),
      PROJEKTOR_API_TOKEN: yield* bindSecret('PROJEKTOR_API_TOKEN'),
      TURSO_API_TOKEN: yield* bindSecret('TURSO_API_TOKEN'),
    }

    const githubAllowedOwnersRaw = yield* Config.String('GITHUB_ALLOWED_OWNERS').pipe(Config.withDefault(''))
    const monidHostsRaw = yield* Config.String('MONID_HOSTS').pipe(Config.withDefault(''))
    const projektorHostsRaw = yield* Config.String('PROJEKTOR_HOSTS').pipe(Config.withDefault(''))
    const tursoOrgsRaw = yield* Config.String('TURSO_ORGANIZATIONS').pipe(Config.withDefault(''))

    const runtimeConfig = {
      githubAllowedOwners: parseCsvList(githubAllowedOwnersRaw),
      monidHosts: parseCsvList(monidHostsRaw),
      projektorHosts: parseCsvList(projektorHostsRaw),
      tursoOrganizations: parseCsvList(tursoOrgsRaw),
    }

    return {
      fetch: Effect.gen(function* () {
        const runtimeContext = yield* RuntimeContext
        const secretStoreLayer = SecretStoreFromBindings(bindings, runtimeContext)
        const httpClientLayer = FetchHttpClient.layer
        const tokenDepsLayer = Layer.mergeAll(secretStoreLayer, httpClientLayer)
        const httpClient = yield* Effect.gen(function* () {
          return yield* HttpClient.HttpClient
        }).pipe(
          // oxlint-disable-next-line rules/no-effect-provide -- Worker fetch composition root resolves FetchHttpClient for GraphQL node owner lookups.
          Effect.provide(httpClientLayer),
        )
        const githubAppLayer = GitHubAppTokenProviderLive({
          allowedOwners: runtimeConfig.githubAllowedOwners,
        }).pipe(
          // oxlint-disable-next-line rules/no-effect-provide -- Worker fetch composition root wires Secrets Store and HttpClient into GitHub App provider.
          Layer.provide(tokenDepsLayer),
        )
        const tursoTokenLayer = TursoDbTokenProviderLive().pipe(
          // oxlint-disable-next-line rules/no-effect-provide -- Worker fetch composition root wires Secrets Store and HttpClient into Turso DB token provider.
          Layer.provide(tokenDepsLayer),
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
          // oxlint-disable-next-line rules/no-effect-provide -- Worker fetch composition root provides request-scoped proxy services to HttpRouter.
          HttpRouter.provideRequest(Layer.mergeAll(secretStoreLayer, registryLayer, transportLayer)),
        )
        const http = yield* HttpRouter.toHttpEffect(routes)
        return yield* http
      }).pipe(Effect.orDie),
    }
  }),
)
