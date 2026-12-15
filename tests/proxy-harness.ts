import type { GatewayMiddlewareContext } from '@cloudflare/zt-types'
import { Array, Context, Effect, Layer, Match, Option, Predicate, Redacted, Ref, Schema, Stream, String } from 'effect'
import type { Scope } from 'effect'
import { SecureRandom, Signature } from 'effect/crypto'
import { Base64 } from 'effect/encoding'
import {
  HttpClient,
  HttpClientRequest,
  HttpClientResponse,
  HttpEffect,
  HttpRouter,
  HttpServerRequest,
  HttpServerResponse,
} from 'effect/http'

import { CloudflareAccountId, makeCloudflareAccountId } from '#src/cloudflare-account.ts'
import { makeUpstreamBearerToken, makeUpstreamBearerTokenLayer, UpstreamBearerToken } from '#src/config.ts'
import type {
  CloudflareBrowserConfigEnv,
  Context7ConfigEnv,
  GitHubConfigEnv,
  MonidConfigEnv,
  ProjektorConfigEnv,
} from '#src/config.ts'
import { GatewayAuth, GatewayAuthDeny } from '#src/gateway-auth.ts'
import { createGatewayRuntime } from '#src/gateway-middleware.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { GitHubAppTokenProvider, GitHubAppTokenProviderStatic } from '#src/github-app.ts'
import { makeGitHubCredentialsLayer } from '#src/github-credentials.ts'
import { isAllowedGitHubOwner } from '#src/github-owner.ts'
import { httpStatusOk } from '#src/http-status.ts'
import { AuthProxyPolicy, AuthProxyPolicyLive } from '#src/policy.ts'
import { makeDomainProxyError } from '#src/proxy.ts'
import { authProxyRouterConfig } from '#src/router.ts'
import { dispatchSingleTokenProxyRequest } from '#src/single-token-runtime.ts'
import type { SingleTokenProxyRouter } from '#src/single-token-runtime.ts'
import { UpstreamTransport } from '#src/upstream.ts'
import {
  CloudflareBrowserProxyRouterLive,
  dispatchCloudflareBrowserProxyRequest,
} from '#src/workers/cloudflare-browser-runtime.ts'
import { Context7ProxyRouterLive } from '#src/workers/context7-runtime.ts'
import { dispatchGitHubProxyRequest, GitHubProxyRouterLive } from '#src/workers/github-runtime.ts'
import { MonidProxyRouterLive } from '#src/workers/monid-runtime.ts'
import { ProjektorProxyRouterLive } from '#src/workers/projektor-runtime.ts'

// Shared test harness for the 6 split proxy Worker tests. It is imported only by `*.test.ts` files.
const httpsPort = 443
const testSourcePort = 50_000

// oxlint-disable-next-line typescript/require-await -- Satisfies Promise-returning Cloudflare Gateway test callback contracts without dummy await.
export const asyncValue = async <A>(value: A): Promise<A> => value

// oxlint-disable-next-line typescript/require-await -- Satisfies Promise-returning Cloudflare Gateway test callback contracts without dummy await.
export const asyncThrow = async (error: unknown): Promise<never> => {
  throw error
}

export const makeTestGatewayContext = (
  identityFn: GatewayMiddlewareContext['identity'] = async () => asyncValue({ email: 'agent@totto2727.dev' }),
  overrides?: Partial<Pick<GatewayMiddlewareContext, 'accountId' | 'host' | 'policyId' | 'sni' | 'uri'>>,
): GatewayMiddlewareContext => {
  const base: GatewayMiddlewareContext = {
    accountId: overrides?.accountId ?? 'test-account',
    devicePosture: async () => asyncValue({ checks: { passed: [] } }),
    domainCategories: [],
    dstIp: '1.1.1.1',
    dstPort: httpsPort,
    host: overrides?.host ?? 'fatedb-api.totto2727.dev',
    identity: identityFn,
    networkProtocol: 'tcp',
    policyId: overrides?.policyId ?? '00000000-0000-0000-0000-000000000000',
    srcIp: '10.0.0.1',
    srcPort: testSourcePort,
    uri: overrides?.uri ?? 'https://fatedb-api.totto2727.dev/api/graphs',
  }
  return Predicate.isNotNullish(overrides?.sni) ? { ...base, sni: overrides.sni } : base
}

export const GatewayAuthAllow: Layer.Layer<GatewayAuth> = Layer.succeed(GatewayAuth, {
  verifyAuthenticated: () => Effect.void,
})

export const githubTestEnv: GitHubConfigEnv = {
  GH_PUBLIC_READONLY_TOKEN: 'ghp_public_readonly_token',
}

export const cloudflareBrowserTestEnv: CloudflareBrowserConfigEnv = {
  CLOUDFLARE_ACCOUNT_ID: 'acct-1',
  CLOUDFLARE_BROWSER_RUN_TOKEN: 'cf-browser-token',
}

export const context7TestEnv: Context7ConfigEnv = {
  CONTEXT7_API_KEY: 'ctx7-token',
}

export const monidTestEnv: MonidConfigEnv = {
  MONID_API_KEY: 'monid-token',
}

export const projektorTestEnv: ProjektorConfigEnv = {
  PROJEKTOR_API_TOKEN: 'projektor-token',
}

export interface CapturedForward {
  url: string
  method: string
  authorization: string | undefined
  bodyText: string
}

export type ProxyTestHandler = (
  request: HttpClientRequest.HttpClientRequest,
) => Effect.Effect<HttpServerResponse.HttpServerResponse>

export const runPromise = <A>(thunk: () => Promise<A>): Effect.Effect<A> =>
  Effect.promise(async () => {
    const result = await thunk()
    return result
  })

export const toWebRequest = (request: HttpClientRequest.HttpClientRequest): Effect.Effect<Request> => {
  const serverRequest = HttpServerRequest.fromClientRequest(request)
  return HttpServerRequest.toWeb(serverRequest.modify({ url: serverRequest.originalUrl })).pipe(Effect.orDie)
}

export const toWebResponse = (response: HttpServerResponse.HttpServerResponse): Response =>
  HttpServerResponse.toWeb(response)

export const readServerResponseText = (response: HttpServerResponse.HttpServerResponse): Effect.Effect<string> =>
  runPromise(async () => {
    const text = await HttpServerResponse.toWeb(response).text()
    return text
  })

export const postJsonRequest = (url: string, payload: unknown): HttpClientRequest.HttpClientRequest =>
  HttpClientRequest.post(url).pipe(HttpClientRequest.bodyText(JSON.stringify(payload), 'application/json'))

export const resolveFetchInputUrl = (input: RequestInfo | URL): string => {
  if (Predicate.isString(input)) {
    return input
  }
  if (input instanceof URL) {
    return input.toString()
  }
  return input.url
}

const drainReadableStream = async (
  reader: ReadableStreamDefaultReader<unknown>,
  decoder: TextDecoder,
): Promise<string> => {
  const chunk = await reader.read()
  if (chunk.done) {
    return decoder.decode()
  }
  const head = chunk.value instanceof Uint8Array ? decoder.decode(chunk.value, { stream: true }) : ''
  const tail = await drainReadableStream(reader, decoder)
  return `${head}${tail}`
}

export const readFetchInitBody = async (body: BodyInit | null | undefined): Promise<string> => {
  if (Predicate.isNullish(body)) {
    return ''
  }
  if (Predicate.isString(body)) {
    return body
  }
  if (body instanceof Uint8Array) {
    return new TextDecoder().decode(body)
  }
  if (body instanceof ReadableStream) {
    const text = await drainReadableStream(body.getReader(), new TextDecoder())
    return text
  }
  return ''
}

export const invokeProxyHandler = (
  handler: ProxyTestHandler,
  request: HttpClientRequest.HttpClientRequest,
): Effect.Effect<HttpServerResponse.HttpServerResponse> => handler(request)

const makeEffectProxyHandler = <R>(
  app: Effect.Effect<
    HttpServerResponse.HttpServerResponse,
    never,
    Scope.Scope | HttpServerRequest.HttpServerRequest | R
  >,
  layer: Layer.Layer<R>,
): Effect.Effect<ProxyTestHandler, never, Scope.Scope> =>
  Effect.gen(function* () {
    const services = yield* Layer.build(layer)
    return (clientRequest) => {
      const serverRequest = HttpServerRequest.fromClientRequest(clientRequest)
      return Effect.scoped(
        app.pipe(
          // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides built router layer per request.
          Effect.provide(services),
          // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides Effect HttpServerRequest per request.
          Effect.provideService(HttpServerRequest.HttpServerRequest, serverRequest),
        ),
      )
    }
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
  const webResponse = toWebResponse(HttpServerResponse.jsonUnsafe(payload, { status: httpStatusOk }))
  return Effect.succeed(HttpClientResponse.fromWeb(request, webResponse))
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

const makeCapturingTransportLayer = (captured: Ref.Ref<CapturedForward[]>): Layer.Layer<UpstreamTransport> =>
  Layer.succeed(UpstreamTransport, {
    forward: ({ headers, request, targetUrl }) =>
      Effect.gen(function* () {
        const bodyText = yield* request.text.pipe(Effect.orElseSucceed(() => ''))
        const entry: CapturedForward = {
          authorization: headers['authorization'],
          bodyText,
          method: request.method,
          url: targetUrl.toString(),
        }
        yield* Ref.update(captured, (items) => [...items, entry])
        return HttpServerResponse.text('upstream-ok', { status: httpStatusOk })
      }),
    forwardText: ({ bodyText, headers, request, targetUrl }) =>
      Effect.gen(function* () {
        const entry: CapturedForward = {
          authorization: headers['authorization'],
          bodyText,
          method: request.method,
          url: targetUrl.toString(),
        }
        yield* Ref.update(captured, (items) => [...items, entry])
        return HttpServerResponse.text('upstream-ok', { status: httpStatusOk })
      }),
  })

const makeSingleTokenTestHandler = (
  routerLayer: Layer.Layer<SingleTokenProxyRouter>,
  bearerTokenLayer: Layer.Layer<UpstreamBearerToken>,
): Effect.Effect<{ captured: Ref.Ref<CapturedForward[]>; handler: ProxyTestHandler }, never, Scope.Scope> =>
  Effect.gen(function* () {
    const captured = yield* Ref.make<CapturedForward[]>([])
    const testLayer = routerLayer.pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides GatewayAuthAllow for unit routing tests.
      Layer.provideMerge(GatewayAuthAllow),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides capturing UpstreamTransport.
      Layer.provideMerge(makeCapturingTransportLayer(captured)),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides strict HttpRouter.RouterConfig.
      Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides typed UpstreamBearerToken.
      Layer.provideMerge(bearerTokenLayer),
    )
    const handler = yield* makeEffectProxyHandler(dispatchSingleTokenProxyRequest, testLayer)
    return { captured, handler }
  })

export const makeGitHubTestHandler = (
  appTokenLayer: Layer.Layer<GitHubAppTokenProvider, never, AuthProxyPolicy> = GitHubAppTokenProviderStatic(
    appInstallationToken,
  ),
  policyLayer: Layer.Layer<AuthProxyPolicy> = AuthProxyPolicyLive,
  env: GitHubConfigEnv = githubTestEnv,
): Effect.Effect<{ captured: Ref.Ref<CapturedForward[]>; handler: ProxyTestHandler }, never, Scope.Scope> =>
  Effect.gen(function* () {
    const captured = yield* Ref.make<CapturedForward[]>([])
    const testLayer = GitHubProxyRouterLive.pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides GatewayAuthAllow for unit routing tests.
      Layer.provideMerge(GatewayAuthAllow),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides static GitHub App token provider.
      Layer.provideMerge(appTokenLayer),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides mock GraphQL HttpClient.
      Layer.provideMerge(Layer.succeed(HttpClient.HttpClient, mockGraphQLHttpClient)),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides WebCrypto Signature.
      Layer.provideMerge(Signature.layerWebCrypto),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides WebCrypto SecureRandom.
      Layer.provideMerge(SecureRandom.layerWebCrypto),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides capturing UpstreamTransport.
      Layer.provideMerge(makeCapturingTransportLayer(captured)),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides AuthProxyPolicy.
      Layer.provideMerge(policyLayer),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides strict HttpRouter.RouterConfig.
      Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides typed GitHubCredentials.
      Layer.provideMerge(makeGitHubCredentialsLayer(env)),
    )
    const handler = yield* makeEffectProxyHandler(dispatchGitHubProxyRequest, testLayer)
    return { captured, handler }
  })

const makeCapturingHttpClient = (captured: Ref.Ref<CapturedForward[]>): HttpClient.HttpClient =>
  HttpClient.make((request) =>
    Effect.gen(function* () {
      const bodyText = yield* Match.value(request.body).pipe(
        Match.tag('Uint8Array', ({ body }) => Effect.succeed(new TextDecoder().decode(body))),
        Match.tag('Raw', ({ body }) => Effect.succeed(Predicate.isString(body) ? body : '')),
        Match.tag('Stream', ({ stream }) =>
          Stream.runCollect(stream).pipe(
            Effect.map((chunks) => Array.map(chunks, (chunk) => new TextDecoder().decode(chunk)).join('')),
            Effect.orElseSucceed(() => ''),
          ),
        ),
        Match.orElse(() => Effect.succeed('')),
      )
      const entry: CapturedForward = {
        authorization: request.headers['authorization'],
        bodyText,
        method: request.method,
        url: request.url,
      }
      yield* Ref.update(captured, (items) => [...items, entry])
      const webResponse = toWebResponse(HttpServerResponse.text('cloudflare-upstream-ok', { status: httpStatusOk }))
      return HttpClientResponse.fromWeb(request, webResponse)
    }),
  )

export const makeCloudflareBrowserTestHandler = (
  gatewayAuthLayer: Layer.Layer<GatewayAuth> = GatewayAuthAllow,
  env: CloudflareBrowserConfigEnv = cloudflareBrowserTestEnv,
): Effect.Effect<
  {
    captured: Ref.Ref<CapturedForward[]>
    handler: ProxyTestHandler
    invokeWithMethod: (method: string, url: string) => Effect.Effect<HttpServerResponse.HttpServerResponse>
    runtime: AuthProxyRuntime<CloudflareBrowserConfigEnv>
  },
  never,
  Scope.Scope
> =>
  Effect.gen(function* () {
    const captured = yield* Ref.make<CapturedForward[]>([])
    const capturingClientLayer = Layer.succeed(HttpClient.HttpClient, makeCapturingHttpClient(captured))
    const testLayer = CloudflareBrowserProxyRouterLive.pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides GatewayAuth layer.
      Layer.provideMerge(gatewayAuthLayer),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides capturing HttpClient for direct api.cloudflare.com egress.
      Layer.provideMerge(capturingClientLayer),
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides strict HttpRouter.RouterConfig.
      Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
    )
    const accountIdLayer = Layer.succeed(
      CloudflareAccountId,
      makeCloudflareAccountId(env.CLOUDFLARE_ACCOUNT_ID, 'CLOUDFLARE_ACCOUNT_ID'),
    )
    const envLayer = Layer.succeed(
      UpstreamBearerToken,
      makeUpstreamBearerToken(env.CLOUDFLARE_BROWSER_RUN_TOKEN, 'CLOUDFLARE_BROWSER_RUN_TOKEN'),
    ).pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides CloudflareAccountId.
      Layer.provideMerge(accountIdLayer),
    )
    const handlerLayer = testLayer.pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness combines env services for Effect handler.
      Layer.provideMerge(envLayer),
    )
    const handler = yield* makeEffectProxyHandler(dispatchCloudflareBrowserProxyRequest, handlerLayer)
    const services = yield* Layer.build(handlerLayer)
    const invokeWithMethod = (method: string, url: string): Effect.Effect<HttpServerResponse.HttpServerResponse> => {
      const baseServerRequest = HttpServerRequest.fromClientRequest(HttpClientRequest.get(url))
      const serverRequest = Object.defineProperty(baseServerRequest, 'method', { value: method })
      return Effect.scoped(
        dispatchCloudflareBrowserProxyRequest.pipe(
          // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides built layer for custom-method test.
          Effect.provide(services),
          // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides custom-method HttpServerRequest.
          Effect.provideService(HttpServerRequest.HttpServerRequest, serverRequest),
        ),
      )
    }
    const webHandler = HttpEffect.toWebHandlerLayer(dispatchCloudflareBrowserProxyRequest, testLayer)
    const runtime = createGatewayRuntime(webHandler, (requestEnv: CloudflareBrowserConfigEnv) =>
      Context.make(
        UpstreamBearerToken,
        makeUpstreamBearerToken(requestEnv.CLOUDFLARE_BROWSER_RUN_TOKEN, 'CLOUDFLARE_BROWSER_RUN_TOKEN'),
      ).pipe(
        Context.add(
          CloudflareAccountId,
          makeCloudflareAccountId(requestEnv.CLOUDFLARE_ACCOUNT_ID, 'CLOUDFLARE_ACCOUNT_ID'),
        ),
      ),
    )
    yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
    return {
      captured,
      handler,
      invokeWithMethod,
      runtime,
    }
  })

export const makeCloudflareBrowserGatewayTestRuntime = (
  env: CloudflareBrowserConfigEnv = cloudflareBrowserTestEnv,
): Effect.Effect<
  { captured: Ref.Ref<CapturedForward[]>; runtime: AuthProxyRuntime<CloudflareBrowserConfigEnv> },
  never,
  Scope.Scope
> =>
  makeCloudflareBrowserTestHandler(GatewayAuthDeny, env).pipe(
    Effect.map(({ captured, runtime }) => ({ captured, runtime })),
  )

export const makeContext7TestHandler = (
  env: Context7ConfigEnv = context7TestEnv,
): Effect.Effect<{ captured: Ref.Ref<CapturedForward[]>; handler: ProxyTestHandler }, never, Scope.Scope> =>
  makeSingleTokenTestHandler(
    Context7ProxyRouterLive,
    makeUpstreamBearerTokenLayer(env.CONTEXT7_API_KEY, 'CONTEXT7_API_KEY'),
  )

export const makeMonidTestHandler = (
  env: MonidConfigEnv = monidTestEnv,
): Effect.Effect<{ captured: Ref.Ref<CapturedForward[]>; handler: ProxyTestHandler }, never, Scope.Scope> =>
  makeSingleTokenTestHandler(MonidProxyRouterLive, makeUpstreamBearerTokenLayer(env.MONID_API_KEY, 'MONID_API_KEY'))

export const makeProjektorTestHandler = (
  env: ProjektorConfigEnv = projektorTestEnv,
): Effect.Effect<{ captured: Ref.Ref<CapturedForward[]>; handler: ProxyTestHandler }, never, Scope.Scope> =>
  makeSingleTokenTestHandler(
    ProjektorProxyRouterLive,
    makeUpstreamBearerTokenLayer(env.PROJEKTOR_API_TOKEN, 'PROJEKTOR_API_TOKEN'),
  )

export const expectedBasic = (token: string): string => `Basic ${Base64.encode(`x-access-token:${token}`)}`
