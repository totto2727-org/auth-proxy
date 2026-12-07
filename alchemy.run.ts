import * as Cloudflare from '@alchemy.run/cloudflare'
import { ALCHEMY_DEV, localState, Stack } from 'alchemy'
import { Effect, Layer } from 'effect'

import workerLayer, { Worker } from './src/entry.workers.ts'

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
    // oxlint-disable-next-line rules/no-effect-provide -- Alchemy Stack composition root wires the Worker layer.
    const worker = yield* Worker.pipe(Effect.provide(workerLayer))
    return { url: worker.url }
  }),
)
