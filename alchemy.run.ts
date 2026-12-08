import * as Cloudflare from '@alchemy.run/cloudflare'
import { ALCHEMY_DEV, localState, Stack } from 'alchemy'
import { Config, Effect, Layer, Redacted } from 'effect'

import type { SecretName } from './src/config.ts'

const emptySecret = Redacted.make('')

// Alchemy binds Config.Redacted values in Worker env as Cloudflare Worker secret_text bindings.
const bindWorkerSecret = (name: SecretName): Config.Config<Redacted.Redacted> =>
  Config.Redacted(name).pipe(Config.withDefault(emptySecret))

// Development stays local; production CI persists state in Alchemy's encrypted Cloudflare state store.
export const DeploymentState = Layer.unwrap(
  ALCHEMY_DEV.pipe(
    Effect.orDie,
    Effect.map((dev) => (dev ? localState() : Cloudflare.state())),
  ),
)

// oxlint-disable-next-line import/no-default-export -- Alchemy loads the Stack default export.
export default Stack(
  'auth-proxy',
  { providers: Cloudflare.providers(), state: DeploymentState },
  Effect.gen(function* () {
    const worker = yield* Cloudflare.Worker('auth-proxy', {
      compatibility: { date: '2026-09-25', flags: ['nodejs_compat'] },
      env: {
        CLOUDFLARE_BROWSER_RUN_TOKEN: bindWorkerSecret('CLOUDFLARE_BROWSER_RUN_TOKEN'),
        CONTEXT7_API_KEY: bindWorkerSecret('CONTEXT7_API_KEY'),
        GITHUB_APP_ID: bindWorkerSecret('GITHUB_APP_ID'),
        GITHUB_APP_PRIVATE_KEY: bindWorkerSecret('GITHUB_APP_PRIVATE_KEY'),
        GITHUB_READ_ALL_TOKEN: bindWorkerSecret('GITHUB_READ_ALL_TOKEN'),
        MONID_API_KEY: bindWorkerSecret('MONID_API_KEY'),
        PROJEKTOR_API_TOKEN: bindWorkerSecret('PROJEKTOR_API_TOKEN'),
        TURSO_API_TOKEN: bindWorkerSecret('TURSO_API_TOKEN'),
      },
      main: './src/worker.ts',
      name: 'auth-proxy',
    })
    return { url: worker.url }
  }),
)
