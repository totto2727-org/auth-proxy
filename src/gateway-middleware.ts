import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { Context } from 'effect'

import { GatewayAuth, makeGatewayAuthFromContext } from './gateway-auth.ts'
import { makeGatewayNextUpstreamTransport, UpstreamTransport } from './upstream.ts'

export interface GatewayRequestInput<Env> {
  context: GatewayMiddlewareContext
  env: Env
  next: GatewayMiddlewareNext
  request: Request
}

export interface AuthProxyRuntime<Env> {
  handleGateway: (input: GatewayRequestInput<Env>) => Promise<Response>
  handleFetch: (request: Request, env: Env) => Promise<Response>
  dispose: () => Promise<void>
}

export interface ManagedWebHandler<EnvServices> {
  dispose: () => Promise<void>
  handler: (request: Request, context: Context.Context<EnvServices>) => Promise<Response>
}

// Injects per-request env services and Gateway bindings into each request's Context without caching env across requests.
export const createGatewayRuntime = <Env, EnvServices>(
  webHandler: ManagedWebHandler<EnvServices>,
  buildEnvContext: (env: Env) => Context.Context<EnvServices>,
): AuthProxyRuntime<Env> => ({
  dispose: webHandler.dispose,
  handleFetch: async (request, env) => {
    const response = await webHandler.handler(request, buildEnvContext(env))
    return response
  },
  handleGateway: async ({ context, env, next, request }) => {
    const requestContext = buildEnvContext(env).pipe(
      Context.add(UpstreamTransport, makeGatewayNextUpstreamTransport(next, request)),
      Context.add(GatewayAuth, makeGatewayAuthFromContext(context)),
    )
    const response = await webHandler.handler(request, requestContext)
    return response
  },
})
