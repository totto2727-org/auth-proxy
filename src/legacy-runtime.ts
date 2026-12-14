import { Context, Effect, Layer } from 'effect'
import { SecureRandom, Signature } from 'effect/crypto'
import { FetchHttpClient, HttpEffect, HttpRouter } from 'effect/http'
import type { HttpClient } from 'effect/http'

import { makeUpstreamBearerToken, UpstreamBearerToken } from './config.ts'
import type { LegacyConfigEnv } from './config.ts'
import { fatedbRoutes, makeFateDbBindingLayer } from './fatedb-proxy.ts'
import type { FateDbBinding, FateDbFetcher } from './fatedb-proxy.ts'
import { GatewayAuthDeny } from './gateway-auth.ts'
import type { GatewayAuth } from './gateway-auth.ts'
import { createGatewayRuntime } from './gateway-middleware.ts'
import type { AuthProxyRuntime } from './gateway-middleware.ts'
import { GitHubAppTokenProviderLive } from './github-app.ts'
import type { GitHubAppTokenProvider } from './github-app.ts'
import { makeGitHubCredentialsLayer } from './github-credentials.ts'
import type { GitHubCredentials } from './github-credentials.ts'
import { githubApiRoutes, githubDotComRoutes, githubUploadsRoutes } from './github-proxy.ts'
import { AuthProxyPolicyLive } from './policy.ts'
import type { AuthProxyPolicy } from './policy.ts'
import { authProxyRouterConfig, dispatchWithRouter, makeHostProxyRouter } from './router.ts'
import type { HostProxyRouterShape } from './router.ts'
import { UpstreamTransportFromHttpClient } from './upstream.ts'
import type { UpstreamTransport } from './upstream.ts'
import { cloudflareBrowserRoutes } from './workers/cloudflare-browser-runtime.ts'
import { context7Routes } from './workers/context7-runtime.ts'
import { monidRoutes } from './workers/monid-runtime.ts'
import { projektorRoutes } from './workers/projektor-runtime.ts'

/*
 * Temporary Phase 1 cutover runtime for the legacy `auth-proxy` Worker.
 * Remove this file, `src/worker.ts`, and the legacy Worker in `alchemy.run.ts` in Phase 2 after `infra` cuts over.
 */
type LegacyProxyRouteServices =
  | AuthProxyPolicy
  | FateDbBinding
  | GatewayAuth
  | GitHubAppTokenProvider
  | GitHubCredentials
  | HttpClient.HttpClient
  | Signature.Signature
  | UpstreamTransport

export type LegacyProxyRuntimeEnv = LegacyConfigEnv & {
  FATEDB?: FateDbFetcher | undefined
}

class LegacyProxyRouter extends Context.Service<LegacyProxyRouter, HostProxyRouterShape<LegacyProxyRouteServices>>()(
  'auth-proxy/LegacyProxyRouter',
) {}

const makeLegacyProxyRouterLive = (env: LegacyConfigEnv): Layer.Layer<LegacyProxyRouter> =>
  Layer.effect(
    LegacyProxyRouter,
    Effect.gen(function* () {
      const githubWebHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(githubDotComRoutes))
      const githubApiHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(githubApiRoutes))
      const githubUploadsHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(githubUploadsRoutes))
      const fatedbHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(fatedbRoutes))
      const cloudflareBase = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(cloudflareBrowserRoutes))
      const context7Base = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(context7Routes))
      const monidBase = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(monidRoutes))
      const projektorBase = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(projektorRoutes))

      const cloudflareHandler = cloudflareBase.pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Temporary legacy router scopes each host to its own typed token.
        Effect.provideService(
          UpstreamBearerToken,
          makeUpstreamBearerToken(env.CLOUDFLARE_BROWSER_RUN_TOKEN, 'CLOUDFLARE_BROWSER_RUN_TOKEN'),
        ),
      )
      const context7Handler = context7Base.pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Temporary legacy router scopes each host to its own typed token.
        Effect.provideService(UpstreamBearerToken, makeUpstreamBearerToken(env.CONTEXT7_API_KEY, 'CONTEXT7_API_KEY')),
      )
      const monidHandler = monidBase.pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Temporary legacy router scopes each host to its own typed token.
        Effect.provideService(UpstreamBearerToken, makeUpstreamBearerToken(env.MONID_API_KEY, 'MONID_API_KEY')),
      )
      const projektorHandler = projektorBase.pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Temporary legacy router scopes each host to its own typed token.
        Effect.provideService(
          UpstreamBearerToken,
          makeUpstreamBearerToken(env.PROJEKTOR_API_TOKEN, 'PROJEKTOR_API_TOKEN'),
        ),
      )

      return yield* makeHostProxyRouter<LegacyProxyRouteServices>({
        'api.github.com': githubApiHandler,
        'api.monid.ai': monidHandler,
        'browser-api.totto2727.dev': cloudflareHandler,
        'context7.com': context7Handler,
        'fatedb-api.totto2727.dev': fatedbHandler,
        'github.com': githubWebHandler,
        'mcp.context7.com': context7Handler,
        'projektor-api.totto2727.dev': projektorHandler,
        'uploads.github.com': githubUploadsHandler,
      })
    }),
  )

const dispatchLegacyProxyRequest = dispatchWithRouter(LegacyProxyRouter)

export const createLegacyProxyRuntime = (env: LegacyProxyRuntimeEnv): AuthProxyRuntime => {
  const appLayer = makeLegacyProxyRouterLive(env).pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides GitHubAppTokenProviderLive.
    Layer.provideMerge(GitHubAppTokenProviderLive),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides UpstreamTransportFromHttpClient.
    Layer.provideMerge(UpstreamTransportFromHttpClient),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides FateDbBinding from Worker env.
    Layer.provideMerge(makeFateDbBindingLayer(env.FATEDB)),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root defaults GatewayAuth to deny for direct fetch.
    Layer.provideMerge(GatewayAuthDeny),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides WebCrypto Signature.
    Layer.provideMerge(Signature.layerWebCrypto),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides WebCrypto SecureRandom.
    Layer.provideMerge(SecureRandom.layerWebCrypto),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides FetchHttpClient.
    Layer.provideMerge(FetchHttpClient.layer),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides AuthProxyPolicyLive.
    Layer.provideMerge(AuthProxyPolicyLive),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides strict HttpRouter.RouterConfig.
    Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides typed GitHubCredentials from Worker env.
    Layer.provideMerge(makeGitHubCredentialsLayer(env)),
  )

  return createGatewayRuntime(HttpEffect.toWebHandlerLayer(dispatchLegacyProxyRequest, appLayer))
}
