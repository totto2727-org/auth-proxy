import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { WorkerEntrypoint } from 'cloudflare:workers'

import { handleGatewayRequest } from './gateway-middleware.ts'

// Cloudflare Gateway Forward invokes the named GatewayMiddleware WorkerEntrypoint class directly.
export class GatewayMiddleware extends WorkerEntrypoint<Record<string, unknown>> {
  // oxlint-disable-next-line typescript/promise-function-async -- WorkerEntrypoint.handle returns the WebHandler Promise directly.
  public handle(request: Request, context: GatewayMiddlewareContext, next: GatewayMiddlewareNext): Promise<Response> {
    return handleGatewayRequest({ context, env: this.env, next, request })
  }
}
