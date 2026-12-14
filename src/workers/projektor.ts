import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { WorkerEntrypoint } from 'cloudflare:workers'

import type { ProjektorProxyEnv } from '#alchemy'
import { makeIsolateRuntimeCache } from '#src/gateway-middleware.ts'

import { createProjektorProxyRuntime } from './projektor-runtime.ts'

const getRuntime = makeIsolateRuntimeCache(createProjektorProxyRuntime)

// Cloudflare Gateway Forward invokes the named GatewayMiddleware WorkerEntrypoint class directly.
export class GatewayMiddleware extends WorkerEntrypoint<ProjektorProxyEnv> {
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
  async fetch(request: Request, env: ProjektorProxyEnv): Promise<Response> {
    const response = await getRuntime(env).handleFetch(request)
    return response
  },
}

// oxlint-disable-next-line import/no-default-export -- Cloudflare Workers default fetch handler requires default export.
export default workerHandler
