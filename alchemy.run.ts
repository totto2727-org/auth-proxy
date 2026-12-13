import * as Cloudflare from '@alchemy.run/cloudflare'
import { ALCHEMY_DEV, localState, Stack } from 'alchemy'
import { Config, Effect, Layer } from 'effect'
import type { Redacted } from 'effect'

import type { SecretName } from './src/config.ts'

// Alchemy binds Redacted<string> values in Worker env as Cloudflare Worker secret_text bindings.
const bindWorkerSecret = (name: SecretName): Config.Config<Redacted.Redacted> => Config.Redacted(name)

const workerCompatibility = {
  date: '2026-09-25',
  flags: ['nodejs_compat'],
}

/*
 * Workers are invoked solely through Cloudflare Gateway Forward (GatewayMiddleware).
 * Disable both stable *.workers.dev URLs and per-version preview URLs to avoid public HTTP exposure.
 */
const disabledWorkersDev = {
  enabled: false,
  previewsEnabled: false,
} as const

// Development stays local; production CI persists state in Alchemy's encrypted Cloudflare state store.
export const DeploymentState = Layer.unwrap(
  ALCHEMY_DEV.pipe(
    Effect.orDie,
    Effect.map((dev) => (dev ? localState() : Cloudflare.state())),
  ),
)

const createGitHubProxyWorker = Effect.gen(function* () {
  const ghAppId = yield* Config.String('GH_APP_ID')
  const ghAppPrivateKey = yield* bindWorkerSecret('GH_APP_PRIVATE_KEY')
  const ghPublicReadonlyToken = yield* bindWorkerSecret('GH_PUBLIC_READONLY_TOKEN')

  return yield* Cloudflare.Worker('auth-proxy-github', {
    compatibility: workerCompatibility,
    env: {
      GH_APP_ID: ghAppId,
      GH_APP_PRIVATE_KEY: ghAppPrivateKey,
      GH_PUBLIC_READONLY_TOKEN: ghPublicReadonlyToken,
    },
    main: './src/workers/github.ts',
    name: 'auth-proxy-github',
    workersDev: disabledWorkersDev,
  })
})

const createFateDbProxyWorker = Effect.gen(function* () {
  const fatedb = Cloudflare.Worker.lookup({ name: 'fatedb' })

  return yield* Cloudflare.Worker('auth-proxy-fatedb', {
    compatibility: workerCompatibility,
    env: {
      FATEDB: Cloudflare.WorkerEntrypoint(fatedb, 'InternalProxyEntrypoint'),
    },
    main: './src/workers/fatedb.ts',
    name: 'auth-proxy-fatedb',
    workersDev: disabledWorkersDev,
  })
})

const createApiTokenProxyWorker = Effect.gen(function* () {
  const cloudflareBrowserRunToken = yield* bindWorkerSecret('CLOUDFLARE_BROWSER_RUN_TOKEN')
  const context7ApiKey = yield* bindWorkerSecret('CONTEXT7_API_KEY')
  const monidApiKey = yield* bindWorkerSecret('MONID_API_KEY')
  const projektorApiToken = yield* bindWorkerSecret('PROJEKTOR_API_TOKEN')

  return yield* Cloudflare.Worker('auth-proxy-api-token', {
    compatibility: workerCompatibility,
    env: {
      CLOUDFLARE_BROWSER_RUN_TOKEN: cloudflareBrowserRunToken,
      CONTEXT7_API_KEY: context7ApiKey,
      MONID_API_KEY: monidApiKey,
      PROJEKTOR_API_TOKEN: projektorApiToken,
    },
    main: './src/workers/api-token.ts',
    name: 'auth-proxy-api-token',
    workersDev: disabledWorkersDev,
  })
})

/*
 * Retained temporarily during Phase 1 cutover so the live Gateway Forward rule (`iac-prod-gateway-auth-proxy-forward`)
 * keeps serving traffic until `infra` switches Gateway Forward to the 3 split Workers (`just cloudflare-up`).
 * Remove this Worker, `src/worker.ts`, and `src/legacy-runtime.ts` in Phase 2 after the cutover is verified.
 */
const createLegacyAuthProxyWorker = Effect.gen(function* () {
  const ghAppId = yield* Config.String('GH_APP_ID')
  const cloudflareBrowserRunToken = yield* bindWorkerSecret('CLOUDFLARE_BROWSER_RUN_TOKEN')
  const context7ApiKey = yield* bindWorkerSecret('CONTEXT7_API_KEY')
  const ghAppPrivateKey = yield* bindWorkerSecret('GH_APP_PRIVATE_KEY')
  const ghPublicReadonlyToken = yield* bindWorkerSecret('GH_PUBLIC_READONLY_TOKEN')
  const monidApiKey = yield* bindWorkerSecret('MONID_API_KEY')
  const projektorApiToken = yield* bindWorkerSecret('PROJEKTOR_API_TOKEN')
  const fatedb = Cloudflare.Worker.lookup({ name: 'fatedb' })

  return yield* Cloudflare.Worker('auth-proxy', {
    compatibility: workerCompatibility,
    env: {
      CLOUDFLARE_BROWSER_RUN_TOKEN: cloudflareBrowserRunToken,
      CONTEXT7_API_KEY: context7ApiKey,
      FATEDB: Cloudflare.WorkerEntrypoint(fatedb, 'InternalProxyEntrypoint'),
      GH_APP_ID: ghAppId,
      GH_APP_PRIVATE_KEY: ghAppPrivateKey,
      GH_PUBLIC_READONLY_TOKEN: ghPublicReadonlyToken,
      MONID_API_KEY: monidApiKey,
      PROJEKTOR_API_TOKEN: projektorApiToken,
    },
    main: './src/worker.ts',
    name: 'auth-proxy',
    workersDev: disabledWorkersDev,
  })
})

export type GitHubProxyEnv = Cloudflare.InferEnv<typeof createGitHubProxyWorker>
export type FateDbProxyEnv = Cloudflare.InferEnv<typeof createFateDbProxyWorker>
export type ApiTokenProxyEnv = Cloudflare.InferEnv<typeof createApiTokenProxyWorker>
export type LegacyAuthProxyEnv = Cloudflare.InferEnv<typeof createLegacyAuthProxyWorker>

// oxlint-disable-next-line import/no-default-export -- Alchemy loads the Stack default export.
export default Stack(
  'auth-proxy',
  { providers: Cloudflare.providers(), state: DeploymentState },
  Effect.gen(function* () {
    const githubWorker = yield* createGitHubProxyWorker
    const fatedbWorker = yield* createFateDbProxyWorker
    const apiTokenWorker = yield* createApiTokenProxyWorker
    const legacyWorker = yield* createLegacyAuthProxyWorker
    return {
      apiToken: { workerId: apiTokenWorker.workerId, workerName: apiTokenWorker.workerName },
      fatedb: { workerId: fatedbWorker.workerId, workerName: fatedbWorker.workerName },
      github: { workerId: githubWorker.workerId, workerName: githubWorker.workerName },
      legacy: { workerId: legacyWorker.workerId, workerName: legacyWorker.workerName },
    }
  }),
)
