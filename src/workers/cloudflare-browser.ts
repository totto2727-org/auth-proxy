import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { WorkerEntrypoint } from 'cloudflare:workers'

import type { CloudflareBrowserProxyEnv } from '#alchemy'
import { makeIsolateRuntimeCache } from '#src/gateway-middleware.ts'

import { createCloudflareBrowserProxyRuntime } from './cloudflare-browser-runtime.ts'

const getRuntime = makeIsolateRuntimeCache(createCloudflareBrowserProxyRuntime)

// Cloudflare Gateway Forward invokes the named GatewayMiddleware WorkerEntrypoint class directly.
export class GatewayMiddleware extends WorkerEntrypoint<CloudflareBrowserProxyEnv> {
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
  async fetch(request: Request, env: CloudflareBrowserProxyEnv): Promise<Response> {
    const response = await getRuntime(env).handleFetch(request)
    return response
  },
}

// oxlint-disable-next-line import/no-default-export -- Cloudflare Workers default fetch handler requires default export.
export default workerHandler
