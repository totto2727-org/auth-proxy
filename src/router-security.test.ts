import { describe, expect, it } from '@effect/vitest'
import { Effect, Layer, Ref } from 'effect'
import type { Scope } from 'effect'
import { SecureRandom, Signature } from 'effect/crypto'
import { HttpClient, HttpClientResponse, HttpEffect, HttpRouter, HttpServerResponse } from 'effect/http'

import { configProviderLayerFromWorkerEnv } from './config.ts'
import { GitHubAppTokenProviderStatic } from './github-app.ts'
import { httpStatusForbidden, httpStatusOk } from './http-status.ts'
import { AuthProxyPolicy, AuthProxyPolicyLive, defaultAuthProxyPolicy } from './policy.ts'
import { authProxyRouterConfig, dispatchProxyRequest, ProxyRouterLive } from './router.ts'
import { TursoDbTokenProviderStatic } from './turso-token.ts'
import { UpstreamTransport } from './upstream.ts'

const longRepoNameLength = 100

const testEnv: Record<string, unknown> = {
  CLOUDFLARE_BROWSER_RUN_TOKEN: 'cf-browser-token',
  CONTEXT7_API_KEY: 'ctx7-token',
  GH_READ_ALL_TOKEN: 'ghp_read_all_token',
  MONID_API_KEY: 'monid-token',
  PROJEKTOR_API_TOKEN: 'projektor-token',
  TURSO_API_TOKEN: 'turso-api-token',
}

type WebRequestHandler = (request: Request) => Promise<Response>

const runPromise = <A>(thunk: () => Promise<A>): Effect.Effect<A> =>
  Effect.promise(async () => {
    const result = await thunk()
    return result
  })

const invokeWebHandler = (handler: WebRequestHandler, request: Request): Effect.Effect<Response> =>
  runPromise(async () => {
    const response = await handler(request)
    return response
  })

const noopHttpClient = HttpClient.make((request) =>
  Effect.succeed(HttpClientResponse.fromWeb(request, new Response('', { status: httpStatusOk }))),
)

const makeSecurityTestHandler = (
  policyLayer?: Layer.Layer<AuthProxyPolicy>,
): Effect.Effect<{ authorizations: Ref.Ref<(string | undefined)[]>; handler: WebRequestHandler }, never, Scope.Scope> =>
  Effect.gen(function* () {
    const authorizations = yield* Ref.make<(string | undefined)[]>([])
    const transportLayer = Layer.succeed(UpstreamTransport, {
      forward: ({ headers }) =>
        Effect.gen(function* () {
          yield* Ref.update(authorizations, (items) => [...items, headers['authorization']])
          return HttpServerResponse.text('upstream-ok', { status: httpStatusOk })
        }),
    })
    const testLayer = ProxyRouterLive.pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides static GitHub App token provider.
      Layer.provideMerge(GitHubAppTokenProviderStatic('ghs_app_installation_token')),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides static Turso DB token provider.
      Layer.provideMerge(TursoDbTokenProviderStatic('turso_short_lived_jwt')),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides noop HttpClient.
      Layer.provideMerge(Layer.succeed(HttpClient.HttpClient, noopHttpClient)),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides WebCrypto Signature.
      Layer.provideMerge(Signature.layerWebCrypto),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides WebCrypto SecureRandom.
      Layer.provideMerge(SecureRandom.layerWebCrypto),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides capturing UpstreamTransport.
      Layer.provideMerge(transportLayer),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides AuthProxyPolicy.
      Layer.provideMerge(policyLayer ?? AuthProxyPolicyLive),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides strict HttpRouter.RouterConfig.
      Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides test env ConfigProvider.
      Layer.provideMerge(configProviderLayerFromWorkerEnv(testEnv)),
    )
    const { dispose, handler } = HttpEffect.toWebHandlerLayer(dispatchProxyRequest, testLayer)
    yield* Effect.addFinalizer(() => runPromise(dispose))
    return { authorizations, handler }
  })

describe('http router security hardening', () => {
  it.effect('blocks encoded slashes, semicolon smuggling, encoded static paths, HPP, and boundary bypasses', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { handler } = yield* makeSecurityTestHandler()

        const blockedRequests = [
          // Encoded forward/backslash traversal
          new Request('https://api.github.com/repos/totto2727-org%2f..%2fexternal/repo/issues', { method: 'POST' }),
          new Request('https://api.github.com/repos/totto2727-org%2F..%2Fexternal/repo/issues', { method: 'POST' }),
          new Request('https://api.github.com/repos/totto2727-org%5c..%5cexternal/repo/issues', { method: 'POST' }),
          // Duplicate ?service= HTTP Parameter Pollution
          new Request(
            'https://github.com/torvalds/linux.git/info/refs?service=git-upload-pack&service=git-receive-pack',
          ),
          // Semicolon path delimiter smuggling (FindMyWay.strictConfig disables useSemicolonDelimiter)
          new Request('https://api.cloudflare.com/client/v4/accounts/acct-1/browser-rendering;foo/zones', {
            method: 'GET',
          }),
          new Request('https://app-totto2727-ai.turso.io/v2/pipeline;evil', { method: 'POST' }),
          // Encoded static path segment (FindMyWay.strictConfig disables decodeStaticPath)
          new Request('https://api.github.com/%72epos/totto2727-org/auth-proxy/issues', { method: 'POST' }),
          // Strict segment boundaries (previously vulnerable to includes/startsWith)
          new Request('https://api.cloudflare.com/client/v4/accounts/acct-1/workers/scripts/browser-rendering', {
            method: 'GET',
          }),
          new Request('https://app-totto2727-ai.turso.io/v2/pipeline-other', { method: 'POST' }),
        ]

        const statuses = yield* Effect.forEach(blockedRequests, (request) =>
          invokeWebHandler(handler, request).pipe(Effect.map((response) => response.status)),
        )

        expect(statuses).toStrictEqual(blockedRequests.map(() => httpStatusForbidden))
      }),
    ),
  )

  it.effect('supports >100-char repository names and HEAD fallback to GET routes', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { handler } = yield* makeSecurityTestHandler()
        const longRepo = `${'a'.repeat(longRepoNameLength)}.git`

        const longUploadPack = yield* invokeWebHandler(
          handler,
          new Request(`https://github.com/totto2727-org/${longRepo}/git-upload-pack`, {
            body: 'want',
            method: 'POST',
          }),
        )
        const headGithub = yield* invokeWebHandler(
          handler,
          new Request('https://github.com/totto2727-org/auth-proxy', { method: 'HEAD' }),
        )
        const headHealth = yield* invokeWebHandler(
          handler,
          new Request('https://auth-proxy.workers.dev/_health', { method: 'HEAD' }),
        )

        expect([longUploadPack.status, headGithub.status, headHealth.status]).toStrictEqual([
          httpStatusOk,
          httpStatusOk,
          httpStatusOk,
        ])
      }),
    ),
  )
})

describe('auth proxy policy layer override', () => {
  it.effect('allows overriding routing and authorization rules via AuthProxyPolicy layer', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const customPolicyLayer = Layer.succeed(AuthProxyPolicy, {
          ...defaultAuthProxyPolicy,
          githubAllowedOwners: ['custom-owner'],
          monidHosts: ['custom-monid.example.com'],
        })
        const { authorizations, handler } = yield* makeSecurityTestHandler(customPolicyLayer)

        const blockedDefaultOwner = yield* invokeWebHandler(
          handler,
          new Request('https://api.github.com/repos/totto2727-org/auth-proxy/issues', {
            body: '{}',
            method: 'POST',
          }),
        )
        const allowedCustomOwner = yield* invokeWebHandler(
          handler,
          new Request('https://api.github.com/repos/custom-owner/repo/issues', {
            body: '{}',
            method: 'POST',
          }),
        )
        const blockedDefaultMonid = yield* invokeWebHandler(
          handler,
          new Request('https://api.monid.ai/v1/monitors', { method: 'GET' }),
        )
        const allowedCustomMonid = yield* invokeWebHandler(
          handler,
          new Request('https://custom-monid.example.com/v1/monitors', { method: 'GET' }),
        )
        const forwardedAuths = yield* Ref.get(authorizations)

        expect([
          blockedDefaultOwner.status,
          allowedCustomOwner.status,
          blockedDefaultMonid.status,
          allowedCustomMonid.status,
        ]).toStrictEqual([httpStatusForbidden, httpStatusOk, httpStatusForbidden, httpStatusOk])
        expect(forwardedAuths).toStrictEqual(['Bearer ghs_app_installation_token', 'Bearer monid-token'])
      }),
    ),
  )
})
