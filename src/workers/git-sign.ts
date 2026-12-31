import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { WorkerEntrypoint } from 'cloudflare:workers'

import type { GitSignProxyEnv } from '#alchemy'

import { createGitSignProxyRuntime } from './git-sign-runtime.ts'

// Static isolate-level runtime: compiles the router once and injects per-request env without caching env.
const runtime = createGitSignProxyRuntime()

// Cloudflare Gateway Forward invokes the named GatewayMiddleware WorkerEntrypoint class directly.
export class GatewayMiddleware extends WorkerEntrypoint<GitSignProxyEnv> {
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
  async fetch(request: Request, env: GitSignProxyEnv): Promise<Response> {
    const response = await runtime.handleFetch(request, env)
    return response
  },
}

// oxlint-disable-next-line import/no-default-export -- Cloudflare Workers default fetch handler requires default export.
export default workerHandler
