import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { WorkerEntrypoint } from 'cloudflare:workers'

import { handleFetchRequest, handleGatewayRequest } from './gateway-middleware.ts'

// Cloudflare Gateway Forward invokes the named GatewayMiddleware WorkerEntrypoint class directly.
export class GatewayMiddleware extends WorkerEntrypoint<Record<string, unknown>> {
  // oxlint-disable-next-line typescript/promise-function-async -- WorkerEntrypoint.handle returns the WebHandler Promise directly.
  public handle(request: Request, context: GatewayMiddlewareContext, next: GatewayMiddlewareNext): Promise<Response> {
    return handleGatewayRequest({ context, env: this.env, next, request })
  }
}

const workerHandler = {
  // oxlint-disable-next-line typescript/promise-function-async -- Default fetch handler returns the WebHandler Promise directly.
  fetch(request: Request, env: Record<string, unknown>): Promise<Response> {
    return handleFetchRequest({ env, request })
  },
}

// oxlint-disable-next-line import/no-default-export -- Cloudflare Workers default fetch handler requires default export.
export default workerHandler
