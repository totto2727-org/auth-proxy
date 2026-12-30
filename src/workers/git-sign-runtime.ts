import { Context, Effect, Layer, Match } from 'effect'
import { Digest, SecureRandom, Signature } from 'effect/crypto'
import { HttpEffect, HttpRouter } from 'effect/http'
import type { HttpServerError, HttpServerResponse } from 'effect/http'

import { GatewayAuthDeny } from '#src/gateway-auth.ts'
import { createGatewayRuntime } from '#src/gateway-middleware.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { GitSignConfig, gitSignGatewayHost, gitSignRoutes, makeGitSignConfig } from '#src/git-sign-proxy.ts'
import type { GitSignConfigEnv } from '#src/git-sign-proxy.ts'
import { httpStatusNotFound } from '#src/http-status.ts'
import { errorResponse } from '#src/proxy.ts'
import { authProxyRouterConfig, dispatchWithRouter, makeHostProxyRouter } from '#src/router.ts'
import type { HostProxyRouterShape } from '#src/router.ts'

export type GitSignRequestServices = Digest.Digest | GitSignConfig | Signature.Signature

const mapRouteNotFoundTo404 = (
  serverError: HttpServerError.HttpServerError,
): Effect.Effect<HttpServerResponse.HttpServerResponse, HttpServerError.HttpServerError> =>
  Match.value(serverError.reason).pipe(
    Match.tag('RouteNotFound', () => Effect.succeed(errorResponse(httpStatusNotFound, 'Not found'))),
    Match.orElse(() => Effect.fail(serverError)),
  )

export class GitSignProxyRouter extends Context.Service<
  GitSignProxyRouter,
  HostProxyRouterShape<GitSignRequestServices>
>()('auth-proxy/GitSignProxyRouter') {}

export const GitSignProxyRouterLive: Layer.Layer<GitSignProxyRouter> = Layer.effect(
  GitSignProxyRouter,
  Effect.gen(function* () {
    const rawHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(gitSignRoutes))
    // Convert RouteNotFound inside the host handler (after GatewayAuth passes) so unknown paths return 404 while direct fetch stays 403.
    const gitSignHandler = rawHandler.pipe(Effect.catchTag('HttpServerError', mapRouteNotFoundTo404))

    return yield* makeHostProxyRouter<GitSignRequestServices>({
      [gitSignGatewayHost]: gitSignHandler,
    })
  }),
)

export const dispatchGitSignProxyRequest = dispatchWithRouter(GitSignProxyRouter)

export const createGitSignProxyRuntime = (): AuthProxyRuntime<GitSignConfigEnv> => {
  const staticAppLayer = GitSignProxyRouterLive.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root defaults GatewayAuth to deny for direct fetch.
    Layer.provideMerge(GatewayAuthDeny),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides WebCrypto Digest for SSHSIG SHA-512 hashing.
    Layer.provideMerge(Digest.layerWebCrypto),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides WebCrypto Signature for Ed25519 SSHSIG signing.
    Layer.provideMerge(Signature.layerWebCrypto),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides WebCrypto SecureRandom required by Signature.layerWebCrypto.
    Layer.provideMerge(SecureRandom.layerWebCrypto),
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides strict HttpRouter.RouterConfig.
    Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
  )

  return createGatewayRuntime(HttpEffect.toWebHandlerLayer(dispatchGitSignProxyRequest, staticAppLayer), (env) =>
    Context.make(GitSignConfig, makeGitSignConfig(env)),
  )
}
