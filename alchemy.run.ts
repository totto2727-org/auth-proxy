import * as Cloudflare from '@alchemy.run/cloudflare'
import { ALCHEMY_DEV, localState, Stack } from 'alchemy'
import { Config, Effect, Layer, Redacted } from 'effect'

import type { SecretName } from './src/config.ts'

const emptySecret = Redacted.make('')

// Alchemy binds Redacted<string> values in Worker env as Cloudflare Worker secret_text bindings.
const bindWorkerSecret = (name: SecretName): Config.Config<Redacted.Redacted> =>
  Config.Redacted(name).pipe(Config.withDefault(emptySecret))

// Development stays local; production CI persists state in Alchemy's encrypted Cloudflare state store.
export const DeploymentState = Layer.unwrap(
  ALCHEMY_DEV.pipe(
    Effect.orDie,
    Effect.map((dev) => (dev ? localState() : Cloudflare.state())),
  ),
)

const createAuthProxyWorker = Effect.gen(function* () {
  const ghAppId = yield* Config.String('GH_APP_ID').pipe(Config.withDefault(''))
  const cloudflareBrowserRunToken = yield* bindWorkerSecret('CLOUDFLARE_BROWSER_RUN_TOKEN')
  const context7ApiKey = yield* bindWorkerSecret('CONTEXT7_API_KEY')
  const ghAppPrivateKey = yield* bindWorkerSecret('GH_APP_PRIVATE_KEY')
  const ghReadAllToken = yield* bindWorkerSecret('GH_READ_ALL_TOKEN')
  const monidApiKey = yield* bindWorkerSecret('MONID_API_KEY')
  const projektorApiToken = yield* bindWorkerSecret('PROJEKTOR_API_TOKEN')
  const fatedb = Cloudflare.Worker.lookup({ name: 'fatedb' })

  return yield* Cloudflare.Worker('auth-proxy', {
    compatibility: { date: '2026-09-25', flags: ['nodejs_compat'] },
    env: {
      CLOUDFLARE_BROWSER_RUN_TOKEN: cloudflareBrowserRunToken,
      CONTEXT7_API_KEY: context7ApiKey,
      FATEDB: Cloudflare.WorkerEntrypoint(fatedb, 'InternalProxyEntrypoint'),
      GH_APP_ID: ghAppId,
      GH_APP_PRIVATE_KEY: ghAppPrivateKey,
      GH_READ_ALL_TOKEN: ghReadAllToken,
      MONID_API_KEY: monidApiKey,
      PROJEKTOR_API_TOKEN: projektorApiToken,
    },
    main: './src/worker.ts',
    name: 'auth-proxy',
  })
})

export type AuthProxyEnv = Cloudflare.InferEnv<typeof createAuthProxyWorker>

// oxlint-disable-next-line import/no-default-export -- Alchemy loads the Stack default export.
export default Stack(
  'auth-proxy',
  { providers: Cloudflare.providers(), state: DeploymentState },
  Effect.gen(function* () {
    const worker = yield* createAuthProxyWorker
    return { url: worker.url }
  }),
)
