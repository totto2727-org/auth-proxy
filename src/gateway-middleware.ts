import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { Context, Layer } from 'effect'
import { FetchHttpClient, HttpEffect } from 'effect/http'
import type { HttpClient } from 'effect/http'

import { configProviderLayerFromWorkerEnv } from './config.ts'
import { GitHubAppTokenProviderLive } from './github-app.ts'
import { dispatchProxyRequest } from './router.ts'
import { TursoDbTokenProviderLive } from './turso-token.ts'
import { makeGatewayNextUpstreamTransport, UpstreamTransport, UpstreamTransportFromHttpClient } from './upstream.ts'

export interface AuthProxyRuntime {
  handleGateway: (request: Request, context: GatewayMiddlewareContext, next: GatewayMiddlewareNext) => Promise<Response>
  handleFetch: (request: Request) => Promise<Response>
  dispose: () => Promise<void>
}

// Single top-level composition root: explicitly wires every application layer in one flat pass.
export const createAuthProxyRuntime = (
  env: object,
  httpClientLayer: Layer.Layer<HttpClient.HttpClient> = FetchHttpClient.layer,
): AuthProxyRuntime => {
  const appLayer = Layer.mergeAll(
    configProviderLayerFromWorkerEnv(env),
    GitHubAppTokenProviderLive(),
    TursoDbTokenProviderLive(),
    UpstreamTransportFromHttpClient,
  ).pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Top-level composition root supplies HttpClient to all application services.
    Layer.provideMerge(httpClientLayer),
  )
  const webHandler = HttpEffect.toWebHandlerLayer(dispatchProxyRequest, appLayer)

  return {
    dispose: webHandler.dispose,
    // oxlint-disable-next-line typescript/promise-function-async -- Adapter returns the Effect WebHandler Promise directly.
    handleFetch: (request) => webHandler.handler(request),
    // oxlint-disable-next-line typescript/promise-function-async -- Adapter returns the Effect WebHandler Promise directly.
    handleGateway: (request, _context, next) =>
      webHandler.handler(request, Context.make(UpstreamTransport, makeGatewayNextUpstreamTransport(next, request))),
  }
}
