import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { env, WorkerEntrypoint } from 'cloudflare:workers'

import { createAuthProxyRuntime } from './gateway-middleware.ts'

// Built once at Worker module initialization so token caches persist per isolate without capturing a request IoContext.
const runtime = createAuthProxyRuntime(env)

// Cloudflare Gateway Forward invokes the named GatewayMiddleware WorkerEntrypoint class directly.
export class GatewayMiddleware extends WorkerEntrypoint {
  // oxlint-disable-next-line eslint/class-methods-use-this, typescript/promise-function-async -- WorkerEntrypoint requires an instance handle method returning the WebHandler Promise directly.
  public handle(request: Request, context: GatewayMiddlewareContext, next: GatewayMiddlewareNext): Promise<Response> {
    return runtime.handleGateway(request, context, next)
  }
}

const workerHandler = {
  // oxlint-disable-next-line typescript/promise-function-async -- Default fetch handler returns the WebHandler Promise directly.
  fetch(request: Request): Promise<Response> {
    return runtime.handleFetch(request)
  },
}

// oxlint-disable-next-line import/no-default-export -- Cloudflare Workers default fetch handler requires default export.
export default workerHandler
