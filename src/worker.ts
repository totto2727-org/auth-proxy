import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { WorkerEntrypoint } from 'cloudflare:workers'

import type { LegacyAuthProxyEnv } from '#alchemy'

import { makeIsolateRuntimeCache } from './gateway-middleware.ts'
import { createLegacyProxyRuntime } from './legacy-runtime.ts'

const getRuntime = makeIsolateRuntimeCache(createLegacyProxyRuntime)

// Temporary Phase 1 cutover entrypoint for the legacy `auth-proxy` Worker.
export class GatewayMiddleware extends WorkerEntrypoint<LegacyAuthProxyEnv> {
  public async handle(
    request: Request,
    context: GatewayMiddlewareContext,
    next: GatewayMiddlewareNext,
  ): Promise<Response> {
    const response = await getRuntime(this.env).handleGateway(request, context, next)
    return response
  }
}

const workerHandler = {
  async fetch(request: Request, env: LegacyAuthProxyEnv): Promise<Response> {
    const response = await getRuntime(env).handleFetch(request)
    return response
  },
}

// oxlint-disable-next-line import/no-default-export -- Cloudflare Workers default fetch handler requires default export.
export default workerHandler
