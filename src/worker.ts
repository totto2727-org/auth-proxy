import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { env, WorkerEntrypoint } from 'cloudflare:workers'

import { createAuthProxyRuntime } from './gateway-middleware.ts'

// Built once at Worker module initialization so token caches persist per isolate without capturing a request IoContext.
const runtime = createAuthProxyRuntime(env)

// Cloudflare Gateway Forward invokes the named GatewayMiddleware WorkerEntrypoint class directly.
export class GatewayMiddleware extends WorkerEntrypoint {
  // oxlint-disable-next-line eslint/class-methods-use-this -- Cloudflare WorkerEntrypoint requires an instance handle method.
  public async handle(
    request: Request,
    context: GatewayMiddlewareContext,
    next: GatewayMiddlewareNext,
  ): Promise<Response> {
    const response = await runtime.handleGateway(request, context, next)
    return response
  }
}

const workerHandler = {
  async fetch(request: Request): Promise<Response> {
    const response = await runtime.handleFetch(request)
    return response
  },
}

// oxlint-disable-next-line import/no-default-export -- Cloudflare Workers default fetch handler requires default export.
export default workerHandler
