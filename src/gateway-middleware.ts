import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { Context, Layer } from 'effect'
import { SecureRandom, Signature } from 'effect/crypto'
import { FetchHttpClient, HttpEffect, HttpRouter } from 'effect/http'
import type { HttpClient } from 'effect/http'

import { configProviderLayerFromWorkerEnv } from './config.ts'
import { GitHubAppTokenProviderLive } from './github-app.ts'
import { AuthProxyPolicyLive } from './policy.ts'
import type { AuthProxyPolicy } from './policy.ts'
import { authProxyRouterConfig, dispatchProxyRequest, ProxyRouterLive } from './router.ts'
import { TursoDbTokenProviderLive } from './turso-token.ts'
import { makeGatewayNextUpstreamTransport, UpstreamTransport, UpstreamTransportFromHttpClient } from './upstream.ts'

export interface AuthProxyRuntime {
  handleGateway: (request: Request, context: GatewayMiddlewareContext, next: GatewayMiddlewareNext) => Promise<Response>
  handleFetch: (request: Request) => Promise<Response>
  dispose: () => Promise<void>
}

export interface AuthProxyRuntimeLayers {
  httpClientLayer?: Layer.Layer<HttpClient.HttpClient> | undefined
  policyLayer?: Layer.Layer<AuthProxyPolicy> | undefined
}

// Single top-level composition root: explicitly wires all foundation and service layers in one flat pass.
export const createAuthProxyRuntime = (env: object, layers?: AuthProxyRuntimeLayers): AuthProxyRuntime => {
  const foundationLayer = Layer.mergeAll(
    configProviderLayerFromWorkerEnv(env),
    layers?.policyLayer ?? AuthProxyPolicyLive,
    layers?.httpClientLayer ?? FetchHttpClient.layer,
    SecureRandom.layerWebCrypto,
    Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig),
  )

  const appLayer = Layer.mergeAll(
    Signature.layerWebCrypto,
    GitHubAppTokenProviderLive,
    TursoDbTokenProviderLive,
    UpstreamTransportFromHttpClient,
    ProxyRouterLive,
  ).pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Top-level composition root supplies all foundation layers in one flat pass.
    Layer.provideMerge(foundationLayer),
  )

  const webHandler = HttpEffect.toWebHandlerLayer(dispatchProxyRequest, appLayer)

  return {
    dispose: webHandler.dispose,
    handleFetch: async (request) => {
      const response = await webHandler.handler(request)
      return response
    },
    handleGateway: async (request, _context, next) => {
      const response = await webHandler.handler(
        request,
        Context.make(UpstreamTransport, makeGatewayNextUpstreamTransport(next, request)),
      )
      return response
    },
  }
}
