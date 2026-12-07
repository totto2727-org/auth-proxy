import * as Cloudflare from '@alchemy.run/cloudflare'
import { localState, Stack } from 'alchemy'
import { Effect } from 'effect'

import workerLayer, { Worker } from './src/entry.workers.ts'

// oxlint-disable-next-line import/no-default-export -- Alchemy loads the Stack default export.
export default Stack(
  'auth-proxy',
  { providers: Cloudflare.providers(), state: localState() },
  Effect.gen(function* () {
    // oxlint-disable-next-line rules/no-effect-provide -- Alchemy Stack composition root wires the Worker layer.
    const worker = yield* Worker.pipe(Effect.provide(workerLayer))
    return { url: worker.url }
  }),
)
