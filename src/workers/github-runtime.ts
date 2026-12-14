import { Context, Effect, Layer } from 'effect'
import { SecureRandom, Signature } from 'effect/crypto'
import { FetchHttpClient, HttpEffect, HttpRouter } from 'effect/http'
import type { HttpClient } from 'effect/http'

import type { GitHubConfigEnv } from '#src/config.ts'
import { createGatewayRuntime } from '#src/gateway-middleware.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { GitHubAppTokenProviderLive } from '#src/github-app.ts'
import type { GitHubAppTokenProvider } from '#src/github-app.ts'
import { makeGitHubCredentialsLayer } from '#src/github-credentials.ts'
import type { GitHubCredentials } from '#src/github-credentials.ts'
import { githubApiRoutes, githubDotComRoutes, githubUploadsRoutes } from '#src/github-proxy.ts'
import { AuthProxyPolicyLive } from '#src/policy.ts'
import type { AuthProxyPolicy } from '#src/policy.ts'
import { authProxyRouterConfig, dispatchWithRouter, makeHostProxyRouter } from '#src/router.ts'
import type { HostProxyRouterShape } from '#src/router.ts'
import { UpstreamTransportFromHttpClient } from '#src/upstream.ts'
import type { UpstreamTransport } from '#src/upstream.ts'

export type GitHubProxyRouteServices =
  | AuthProxyPolicy
  | GitHubAppTokenProvider
  | GitHubCredentials
  | HttpClient.HttpClient
  | Signature.Signature
  | UpstreamTransport

export class GitHubProxyRouter extends Context.Service<
  GitHubProxyRouter,
  HostProxyRouterShape<GitHubProxyRouteServices>
>()('auth-proxy/GitHubProxyRouter') {}

export const GitHubProxyRouterLive: Layer.Layer<GitHubProxyRouter> = Layer.effect(
  GitHubProxyRouter,
  Effect.gen(function* () {
    const githubWebHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(githubDotComRoutes))
    const githubApiHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(githubApiRoutes))
    const githubUploadsHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(githubUploadsRoutes))

    return yield* makeHostProxyRouter<GitHubProxyRouteServices>({
      'api.github.com': githubApiHandler,
      'github.com': githubWebHandler,
      'uploads.github.com': githubUploadsHandler,
    })
  }),
)

export const dispatchGitHubProxyRequest = dispatchWithRouter(GitHubProxyRouter)

export const createGitHubProxyRuntime = (env: GitHubConfigEnv): AuthProxyRuntime => {
  const appLayer = GitHubProxyRouterLive.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides GitHubAppTokenProviderLive.
    Layer.provideMerge(GitHubAppTokenProviderLive),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides UpstreamTransportFromHttpClient.
    Layer.provideMerge(UpstreamTransportFromHttpClient),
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

  return createGatewayRuntime(HttpEffect.toWebHandlerLayer(dispatchGitHubProxyRequest, appLayer))
}
