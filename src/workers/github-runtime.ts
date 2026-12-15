import { Context, Effect, Layer } from 'effect'
import { SecureRandom, Signature } from 'effect/crypto'
import { FetchHttpClient, HttpEffect, HttpRouter } from 'effect/http'
import type { HttpClient } from 'effect/http'

import type { GitHubConfigEnv } from '#src/config.ts'
import { GatewayAuthDeny } from '#src/gateway-auth.ts'
import { createGatewayRuntime, UpstreamTransportFromGatewayNext } from '#src/gateway-middleware.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { GitHubAppTokenProviderLive } from '#src/github-app.ts'
import type { GitHubAppTokenProvider } from '#src/github-app.ts'
import { GitHubCredentials, makeGitHubCredentials } from '#src/github-credentials.ts'
import { githubApiRoutes, githubDotComRoutes, githubUploadsRoutes } from '#src/github-proxy.ts'
import { AuthProxyPolicyLive } from '#src/policy.ts'
import type { AuthProxyPolicy } from '#src/policy.ts'
import { authProxyRouterConfig, dispatchWithRouter, makeHostProxyRouter } from '#src/router.ts'
import type { HostProxyRouterShape } from '#src/router.ts'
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

export const createGitHubProxyRuntime = (): AuthProxyRuntime<GitHubConfigEnv> => {
  const staticAppLayer = GitHubProxyRouterLive.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root defaults GatewayAuth to deny for direct fetch.
    Layer.provideMerge(GatewayAuthDeny),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root wires UpstreamTransportFromGatewayNext (fails closed without GatewayNextFetch).
    Layer.provideMerge(UpstreamTransportFromGatewayNext),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides GitHubAppTokenProviderLive.
    Layer.provideMerge(GitHubAppTokenProviderLive),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides WebCrypto Signature.
    Layer.provideMerge(Signature.layerWebCrypto),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides WebCrypto SecureRandom.
    Layer.provideMerge(SecureRandom.layerWebCrypto),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides FetchHttpClient for GitHub App/GraphQL node lookups.
    Layer.provideMerge(FetchHttpClient.layer),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides AuthProxyPolicyLive.
    Layer.provideMerge(AuthProxyPolicyLive),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides strict HttpRouter.RouterConfig.
    Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
  )

  return createGatewayRuntime(HttpEffect.toWebHandlerLayer(dispatchGitHubProxyRequest, staticAppLayer), (env) =>
    Context.make(GitHubCredentials, makeGitHubCredentials(env)),
  )
}
