import { Array, Effect, Layer, Match, Option, Predicate, Redacted, Ref, Schema, String } from 'effect'
import type { Scope } from 'effect'
import { SecureRandom, Signature } from 'effect/crypto'
import { Base64 } from 'effect/encoding'
import { HttpClient, HttpClientResponse, HttpEffect, HttpRouter, HttpServerResponse } from 'effect/http'

import { configProviderLayerFromWorkerEnv } from '#src/config.ts'
import { makeFateDbBindingLayer } from '#src/fatedb-proxy.ts'
import { GatewayAuthDeny } from '#src/gateway-auth.ts'
import type { AuthProxyRuntimeEnv } from '#src/gateway-middleware.ts'
import { GitHubAppTokenProvider, GitHubAppTokenProviderStatic } from '#src/github-app.ts'
import { isAllowedGitHubOwner } from '#src/github-owner.ts'
import { httpStatusOk } from '#src/http-status.ts'
import { AuthProxyPolicy, AuthProxyPolicyLive } from '#src/policy.ts'
import { makeDomainProxyError } from '#src/proxy.ts'
import { authProxyRouterConfig, dispatchProxyRequest, ProxyRouterLive } from '#src/router.ts'
import { UpstreamTransport } from '#src/upstream.ts'

// Shared test harness for the proxy router tests. It is imported only by `*.test.ts` files.
const emptyBufferLength = 0
export const testEnv: AuthProxyRuntimeEnv = {
  CLOUDFLARE_BROWSER_RUN_TOKEN: 'cf-browser-token',
  CONTEXT7_API_KEY: 'ctx7-token',
  GH_PUBLIC_READONLY_TOKEN: 'ghp_public_readonly_token',
  MONID_API_KEY: 'monid-token',
  PROJEKTOR_API_TOKEN: 'projektor-token',
}

export interface CapturedForward {
  url: string
  method: string
  authorization: string | undefined
  bodyText: string
}

export type WebRequestHandler = (request: Request) => Promise<Response>

export const runPromise = <A>(thunk: () => Promise<A>): Effect.Effect<A> =>
  Effect.promise(async () => {
    const result = await thunk()
    return result
  })

export const invokeWebHandler = (handler: WebRequestHandler, request: Request): Effect.Effect<Response> =>
  runPromise(async () => {
    const response = await handler(request)
    return response
  })

const GraphQLVariablesIdStruct = Schema.Struct({
  id: Schema.optional(Schema.String),
})

const GraphQLNodeVariablesSchema = Schema.Struct({
  variables: Schema.optional(GraphQLVariablesIdStruct),
})

const decodeGraphQLNodeVariables = Schema.decodeUnknownOption(Schema.fromJsonString(GraphQLNodeVariablesSchema))

const resolveMockNodeOwnerPayload = (nodeId: string | undefined): Record<string, unknown> => {
  if (nodeId === 'R_allowed_node') {
    return { data: { node: { repository: { owner: { login: 'totto2727-org' } } } } }
  }
  if (nodeId === 'R_external_node') {
    return { data: { node: { repository: { owner: { login: 'external-org' } } } } }
  }
  return { data: { node: undefined } }
}

const mockGraphQLHttpClient = HttpClient.make((request) => {
  const bodyText = Match.value(request.body).pipe(
    Match.tag('Uint8Array', ({ body }) => new TextDecoder().decode(body)),
    Match.tag('Raw', ({ body }) => (Predicate.isString(body) ? body : '')),
    Match.orElse(() => ''),
  )
  const parsed = decodeGraphQLNodeVariables(bodyText)
  const nodeId = Option.isSome(parsed) ? parsed.value.variables?.id : undefined
  const payload = resolveMockNodeOwnerPayload(nodeId)
  return Effect.succeed(HttpClientResponse.fromWeb(request, Response.json(payload, { status: httpStatusOk })))
})

export const appInstallationToken = 'ghs_app_installation_token'

/*
 * Test double for the App installations: it issues `appInstallationToken` only for allowed owners listed in
 * `installedOwners`, like `GitHubAppTokenProviderLive` after it resolves `GET /app/installations`.
 */
export const makeInstalledOwnersAppTokenLayer = (
  installedOwners: string[],
): Layer.Layer<GitHubAppTokenProvider, never, AuthProxyPolicy> =>
  Layer.effect(
    GitHubAppTokenProvider,
    Effect.gen(function* () {
      const policy = yield* AuthProxyPolicy
      const findToken = (owner: string): Option.Option<Redacted.Redacted> =>
        isAllowedGitHubOwner(owner, policy.githubAllowedOwners) &&
        Array.contains(installedOwners, String.toLowerCase(owner))
          ? Option.some(Redacted.make(appInstallationToken))
          : Option.none()
      return {
        findInstallationTokenForOwner: (owner) => Effect.succeed(findToken(owner)),
        getInstallationTokenForOwner: (owner) =>
          Option.match(findToken(owner), {
            onNone: () =>
              Effect.fail(makeDomainProxyError.ProxyForbidden({ reason: `GitHub App is not installed on ${owner}` })),
            onSome: (token) => Effect.succeed(token),
          }),
      }
    }),
  )

export const makeTestHandler = (
  appTokenLayer: Layer.Layer<GitHubAppTokenProvider, never, AuthProxyPolicy> = GitHubAppTokenProviderStatic(
    appInstallationToken,
  ),
): Effect.Effect<{ captured: Ref.Ref<CapturedForward[]>; handler: WebRequestHandler }, never, Scope.Scope> =>
  Effect.gen(function* () {
    const captured = yield* Ref.make<CapturedForward[]>([])
    const transportLayer = Layer.succeed(UpstreamTransport, {
      forward: ({ bodyOverride, headers, request, targetUrl }) =>
        Effect.gen(function* () {
          const bodyBytes =
            bodyOverride ??
            new Uint8Array(
              yield* request.arrayBuffer.pipe(Effect.orElseSucceed(() => new ArrayBuffer(emptyBufferLength))),
            )
          const entry: CapturedForward = {
            authorization: headers['authorization'],
            bodyText: new TextDecoder().decode(bodyBytes),
            method: request.method,
            url: targetUrl.toString(),
          }
          yield* Ref.update(captured, (items) => [...items, entry])
          return HttpServerResponse.text('upstream-ok', { status: httpStatusOk })
        }),
    })
    const fateDbLayer = makeFateDbBindingLayer(undefined)
    const testLayer = ProxyRouterLive.pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides static GitHub App token provider.
      Layer.provideMerge(appTokenLayer),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides FateDbBinding layer.
      Layer.provideMerge(fateDbLayer),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides GatewayAuth layer.
      Layer.provideMerge(GatewayAuthDeny),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides mock GraphQL HttpClient.
      Layer.provideMerge(Layer.succeed(HttpClient.HttpClient, mockGraphQLHttpClient)),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides WebCrypto Signature.
      Layer.provideMerge(Signature.layerWebCrypto),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides WebCrypto SecureRandom.
      Layer.provideMerge(SecureRandom.layerWebCrypto),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides capturing UpstreamTransport.
      Layer.provideMerge(transportLayer),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides AuthProxyPolicy.
      Layer.provideMerge(AuthProxyPolicyLive),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides strict HttpRouter.RouterConfig.
      Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides test env ConfigProvider.
      Layer.provideMerge(configProviderLayerFromWorkerEnv(testEnv)),
    )
    const { dispose, handler } = HttpEffect.toWebHandlerLayer(dispatchProxyRequest, testLayer)
    yield* Effect.addFinalizer(() => runPromise(dispose))
    return { captured, handler }
  })

export const expectedBasic = (token: string): string => `Basic ${Base64.encode(`x-access-token:${token}`)}`
