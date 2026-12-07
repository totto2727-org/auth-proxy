import * as Cloudflare from '@alchemy.run/cloudflare'
import { Worker as AlchemyWorkerHost, WorkerEnvironment } from '@alchemy.run/cloudflare/Workers'
import { RuntimeContext } from 'alchemy/RuntimeContext'
import { Array, Config, Effect, Layer, Redacted, String } from 'effect'
import { FetchHttpClient, HttpClient, HttpRouter } from 'effect/http'

import { GitHubAppTokenProviderLive } from './github-app.ts'
import { makeGraphQLNodeOwnerResolver } from './github-proxy.ts'
import { AuthProxyRoutes, parseCsvList, ProxyRegistryLive } from './router.ts'
import { SecretStoreFromBindings, SecretStoreFromRawEnv, secretsStoreName } from './secrets.ts'
import type { SecretBindings, SecretName } from './secrets.ts'
import { TursoDbTokenProviderLive } from './turso-token.ts'
import { UpstreamTransportFromHttpClient } from './upstream.ts'

export class Worker extends Cloudflare.Worker<Worker, Cloudflare.WorkerShape>()('auth-proxy') {}

const managedSecretNames: SecretName[] = [
  'GITHUB_APP_ID',
  'GITHUB_APP_PRIVATE_KEY',
  'GITHUB_READ_ALL_TOKEN',
  'CLOUDFLARE_BROWSER_RUN_TOKEN',
  'CONTEXT7_API_KEY',
  'MONID_API_KEY',
  'PROJEKTOR_API_TOKEN',
  'TURSO_API_TOKEN',
]

const emptySecret = Redacted.make('')

const optionalSecretConfig = (name: SecretName): Config.Config<Redacted.Redacted> =>
  Config.Redacted(name).pipe(Config.withDefault(emptySecret))

const bindLocalSecrets = Effect.gen(function* () {
  const store = yield* Cloudflare.SecretsStore.Store(secretsStoreName, {
    adopt: true,
    name: secretsStoreName,
  })
  const entries = yield* Effect.forEach(managedSecretNames, (name) =>
    Effect.gen(function* () {
      const value = yield* optionalSecretConfig(name)
      const resource = yield* Cloudflare.SecretsStore.Secret(name, {
        name,
        store,
        value,
      })
      const client = yield* Cloudflare.SecretsStore.ReadSecret(resource).pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Local dev composition root attaches Alchemy's Secrets Store binding provider.
        Effect.provide(Cloudflare.SecretsStore.ReadSecretBinding),
      )
      return [name, client] as const
    }),
  )
  return Object.fromEntries(Array.fromIterable(entries)) as SecretBindings
})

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
    // Production deploys reference infra-managed `auth-proxy-secrets-store` (ESC: `cloudflare-auth-proxy-secrets-store/production`) by store_id without duplicating resources.
    // Local `alchemy dev` falls back to simulated Secrets Store resources when CLOUDFLARE_SECRETS_STORE_ID is unset.
    const externalStoreId = String.trim(
      yield* Config.String('CLOUDFLARE_SECRETS_STORE_ID').pipe(Config.withDefault('')),
    )
    const workerEnv = yield* WorkerEnvironment
    const host = yield* AlchemyWorkerHost

    const localBindings: SecretBindings = yield* Effect.gen(function* () {
      if (!String.isEmpty(externalStoreId)) {
        yield* Effect.forEach(managedSecretNames, (name) =>
          host.bind`secrets-store-${name}`({
            bindings: [{ name, secretName: name, storeId: externalStoreId, type: 'secrets_store_secret' }],
          }),
        )
        // oxlint-disable-next-line rules/no-empty-object -- External store bindings are read directly from WorkerEnvironment at request time.
        return {}
      }
      return yield* bindLocalSecrets
    })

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
        const secretStoreLayer = String.isEmpty(externalStoreId)
          ? SecretStoreFromBindings(localBindings, runtimeContext)
          : SecretStoreFromRawEnv(workerEnv as Record<string, unknown>)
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
