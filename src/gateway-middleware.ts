import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { Context, Predicate } from 'effect'

import { GatewayAuth, makeGatewayAuthFromContext } from './gateway-auth.ts'
import { makeGatewayNextUpstreamTransport, UpstreamTransport } from './upstream.ts'

export interface AuthProxyRuntime {
  handleGateway: (request: Request, context: GatewayMiddlewareContext, next: GatewayMiddlewareNext) => Promise<Response>
  handleFetch: (request: Request) => Promise<Response>
  dispose: () => Promise<void>
}

export interface ManagedWebHandler {
  dispose: () => Promise<void>
  handler: (request: Request, context?: Context.Context<never>) => Promise<Response>
}

export const createGatewayRuntime = (webHandler: ManagedWebHandler): AuthProxyRuntime => ({
  dispose: webHandler.dispose,
  handleFetch: async (request) => {
    const response = await webHandler.handler(request)
    return response
  },
  handleGateway: async (request, context, next) => {
    const requestContext = Context.make(UpstreamTransport, makeGatewayNextUpstreamTransport(next, request)).pipe(
      Context.add(GatewayAuth, makeGatewayAuthFromContext(context)),
    )
    const response = await webHandler.handler(request, requestContext)
    return response
  },
})

// Lazily initializes and caches one AuthProxyRuntime per Worker env object (one per Cloudflare isolate).
export const makeIsolateRuntimeCache = <Env extends object>(
  createRuntime: (env: Env) => AuthProxyRuntime,
): ((env: Env) => AuthProxyRuntime) => {
  const cache = new WeakMap<Env, AuthProxyRuntime>()
  return (env) => {
    const cached = cache.get(env)
    if (Predicate.isNotNullish(cached)) {
      return cached
    }
    const runtime = createRuntime(env)
    cache.set(env, runtime)
    return runtime
  }
}
