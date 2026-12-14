import { Context, Effect, Layer, Option } from 'effect'
import { SecureRandom, Signature } from 'effect/crypto'
import { FetchHttpClient, HttpEffect, HttpRouter, HttpServerRequest } from 'effect/http'
import type { HttpClient } from 'effect/http'

import { makeUpstreamBearerToken, UpstreamBearerToken } from './config.ts'
import type { LegacyConfigEnv, UpstreamBearerTokenShape } from './config.ts'
import { FateDbBinding, fatedbRoutes } from './fatedb-proxy.ts'
import type { FateDbFetcher } from './fatedb-proxy.ts'
import { GatewayAuthDeny } from './gateway-auth.ts'
import type { GatewayAuth } from './gateway-auth.ts'
import { createGatewayRuntime } from './gateway-middleware.ts'
import type { AuthProxyRuntime } from './gateway-middleware.ts'
import { GitHubAppTokenProviderLive } from './github-app.ts'
import type { GitHubAppTokenProvider } from './github-app.ts'
import { GitHubCredentials, makeGitHubCredentials } from './github-credentials.ts'
import { githubApiRoutes, githubDotComRoutes, githubUploadsRoutes } from './github-proxy.ts'
import { httpStatusBadRequest } from './http-status.ts'
import { AuthProxyPolicyLive } from './policy.ts'
import type { AuthProxyPolicy } from './policy.ts'
import { errorResponse, resolveTargetUrl } from './proxy.ts'
import { authProxyRouterConfig, makeHostProxyRouter } from './router.ts'
import type { CompiledHostEffect } from './router.ts'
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
interface LegacyBearerTokensShape {
  cloudflareBrowser: UpstreamBearerTokenShape
  context7: UpstreamBearerTokenShape
  monid: UpstreamBearerTokenShape
  projektor: UpstreamBearerTokenShape
}

class LegacyBearerTokens extends Context.Service<LegacyBearerTokens, LegacyBearerTokensShape>()(
  'auth-proxy/LegacyBearerTokens',
) {}

type LegacyProxyRouteServices =
  | AuthProxyPolicy
  | FateDbBinding
  | GatewayAuth
  | GitHubAppTokenProvider
  | GitHubCredentials
  | HttpClient.HttpClient
  | LegacyBearerTokens
  | Signature.Signature
  | UpstreamTransport

export type LegacyProxyRuntimeEnv = LegacyConfigEnv & {
  FATEDB?: FateDbFetcher | undefined
}

const bindLegacyToken = <R>(
  handler: CompiledHostEffect<R | UpstreamBearerToken>,
  select: (tokens: LegacyBearerTokensShape) => UpstreamBearerTokenShape,
): CompiledHostEffect<Exclude<R, UpstreamBearerToken> | LegacyBearerTokens> =>
  Effect.gen(function* () {
    const tokens = yield* LegacyBearerTokens
    return yield* handler.pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Temporary legacy router scopes each host to its per-request token.
      Effect.provideService(UpstreamBearerToken, select(tokens)),
    )
  })

export const createLegacyProxyRuntime = (): AuthProxyRuntime<LegacyProxyRuntimeEnv> => {
  const staticAppLayer = GitHubAppTokenProviderLive.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Composition root provides UpstreamTransportFromHttpClient.
    Layer.provideMerge(UpstreamTransportFromHttpClient),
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
  )

  const webHandler = HttpEffect.toWebHandlerLayerWith(staticAppLayer, {
    toHandler: () =>
      Effect.scoped(
        Effect.gen(function* () {
          const githubWebHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(githubDotComRoutes))
          const githubApiHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(githubApiRoutes))
          const githubUploadsHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(githubUploadsRoutes))
          const fatedbHandler = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(fatedbRoutes))
          const cloudflareBase = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(cloudflareBrowserRoutes))
          const context7Base = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(context7Routes))
          const monidBase = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(monidRoutes))
          const projektorBase = yield* HttpRouter.toHttpEffect(HttpRouter.addAll(projektorRoutes))

          const router = yield* makeHostProxyRouter<LegacyProxyRouteServices>({
            'api.github.com': githubApiHandler,
            'api.monid.ai': bindLegacyToken(monidBase, (tokens) => tokens.monid),
            'browser-api.totto2727.dev': bindLegacyToken(cloudflareBase, (tokens) => tokens.cloudflareBrowser),
            'context7.com': bindLegacyToken(context7Base, (tokens) => tokens.context7),
            'fatedb-api.totto2727.dev': fatedbHandler,
            'github.com': githubWebHandler,
            'mcp.context7.com': bindLegacyToken(context7Base, (tokens) => tokens.context7),
            'projektor-api.totto2727.dev': bindLegacyToken(projektorBase, (tokens) => tokens.projektor),
            'uploads.github.com': githubUploadsHandler,
          })

          return Effect.gen(function* () {
            const request = yield* HttpServerRequest.HttpServerRequest
            const targetUrl = resolveTargetUrl(request)
            if (Option.isNone(targetUrl)) {
              return errorResponse(httpStatusBadRequest, 'Invalid target URL')
            }
            return yield* router.dispatch(targetUrl.value)
          })
        }),
      ),
  })

  return createGatewayRuntime(webHandler, (env) =>
    Context.make(FateDbBinding, Option.fromNullishOr(env.FATEDB)).pipe(
      Context.add(GitHubCredentials, makeGitHubCredentials(env)),
      Context.add(LegacyBearerTokens, {
        cloudflareBrowser: makeUpstreamBearerToken(env.CLOUDFLARE_BROWSER_RUN_TOKEN, 'CLOUDFLARE_BROWSER_RUN_TOKEN'),
        context7: makeUpstreamBearerToken(env.CONTEXT7_API_KEY, 'CONTEXT7_API_KEY'),
        monid: makeUpstreamBearerToken(env.MONID_API_KEY, 'MONID_API_KEY'),
        projektor: makeUpstreamBearerToken(env.PROJEKTOR_API_TOKEN, 'PROJEKTOR_API_TOKEN'),
      }),
    ),
  )
}
