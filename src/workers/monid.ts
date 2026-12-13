import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { WorkerEntrypoint } from 'cloudflare:workers'

import type { MonidProxyEnv } from '#alchemy'
import { makeIsolateRuntimeCache } from '#src/gateway-middleware.ts'

import { createMonidProxyRuntime } from './monid-runtime.ts'

const getRuntime = makeIsolateRuntimeCache(createMonidProxyRuntime)

// Cloudflare Gateway Forward invokes the named GatewayMiddleware WorkerEntrypoint class directly.
export class GatewayMiddleware extends WorkerEntrypoint<MonidProxyEnv> {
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
  async fetch(request: Request, env: MonidProxyEnv): Promise<Response> {
    const response = await getRuntime(env).handleFetch(request)
    return response
  },
}

// oxlint-disable-next-line import/no-default-export -- Cloudflare Workers default fetch handler requires default export.
export default workerHandler
