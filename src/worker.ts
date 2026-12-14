import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { WorkerEntrypoint } from 'cloudflare:workers'

import type { LegacyAuthProxyEnv } from '#alchemy'

import { createLegacyProxyRuntime } from './legacy-runtime.ts'

// Static isolate-level runtime: compiles the router once and injects per-request env without caching env.
const runtime = createLegacyProxyRuntime()

// Temporary Phase 1 cutover entrypoint for the legacy `auth-proxy` Worker.
export class GatewayMiddleware extends WorkerEntrypoint<LegacyAuthProxyEnv> {
  public async handle(
    request: Request,
    context: GatewayMiddlewareContext,
    next: GatewayMiddlewareNext,
  ): Promise<Response> {
    const response = await runtime.handleGateway({ context, env: this.env, next, request })
    return response
  }
}

const workerHandler = {
  async fetch(request: Request, env: LegacyAuthProxyEnv): Promise<Response> {
    const response = await runtime.handleFetch(request, env)
    return response
  },
}

// oxlint-disable-next-line import/no-default-export -- Cloudflare Workers default fetch handler requires default export.
export default workerHandler
