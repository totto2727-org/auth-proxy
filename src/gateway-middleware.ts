import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { Context, Layer } from 'effect'
import { SecureRandom, Signature } from 'effect/crypto'
import { FetchHttpClient, HttpEffect, HttpRouter } from 'effect/http'
import type { HttpClient } from 'effect/http'

import { configProviderLayerFromWorkerEnv } from './config.ts'
import { makeFateDbServiceLayer } from './fatedb-proxy.ts'
import type { FateDbBinding, FateDbService } from './fatedb-proxy.ts'
import { GatewayAuth, GatewayAuthDeny, makeGatewayAuthFromContext } from './gateway-auth.ts'
import { GitHubAppTokenProviderLive } from './github-app.ts'
import { AuthProxyPolicyLive } from './policy.ts'
import type { AuthProxyPolicy } from './policy.ts'
import { authProxyRouterConfig, dispatchProxyRequest, ProxyRouterLive } from './router.ts'
import { makeGatewayNextUpstreamTransport, UpstreamTransport, UpstreamTransportFromHttpClient } from './upstream.ts'

export interface AuthProxyRuntime {
  handleGateway: (request: Request, context: GatewayMiddlewareContext, next: GatewayMiddlewareNext) => Promise<Response>
  handleFetch: (request: Request) => Promise<Response>
  dispose: () => Promise<void>
}

export type AuthProxyRuntimeEnv = Partial<Omit<Cloudflare.Env, 'FATEDB'>> & {
  FATEDB?: FateDbBinding | undefined
}

export interface AuthProxyRuntimeLayers {
  fateDbLayer?: Layer.Layer<FateDbService> | undefined
  httpClientLayer?: Layer.Layer<HttpClient.HttpClient> | undefined
  policyLayer?: Layer.Layer<AuthProxyPolicy> | undefined
}

// Single top-level composition root: explicitly wires every application layer in one pipeline.
export const createAuthProxyRuntime = (env: AuthProxyRuntimeEnv, layers?: AuthProxyRuntimeLayers): AuthProxyRuntime => {
  const appLayer = ProxyRouterLive.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides GitHubAppTokenProviderLive.
    Layer.provideMerge(GitHubAppTokenProviderLive),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides UpstreamTransportFromHttpClient.
    Layer.provideMerge(UpstreamTransportFromHttpClient),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides FateDbService from Service Binding.
    Layer.provideMerge(layers?.fateDbLayer ?? makeFateDbServiceLayer(env.FATEDB)),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root defaults GatewayAuth to deny for direct fetch.
    Layer.provideMerge(GatewayAuthDeny),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides WebCrypto Signature.
    Layer.provideMerge(Signature.layerWebCrypto),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides WebCrypto SecureRandom.
    Layer.provideMerge(SecureRandom.layerWebCrypto),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides HttpClient.
    Layer.provideMerge(layers?.httpClientLayer ?? FetchHttpClient.layer),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides AuthProxyPolicy.
    Layer.provideMerge(layers?.policyLayer ?? AuthProxyPolicyLive),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides strict HttpRouter.RouterConfig.
    Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides Worker env ConfigProvider.
    Layer.provideMerge(configProviderLayerFromWorkerEnv(env)),
  )

  const webHandler = HttpEffect.toWebHandlerLayer(dispatchProxyRequest, appLayer)

  return {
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
  }
}
