import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { describe, expect, it } from '@effect/vitest'
import { Effect, Match, Option, Ref } from 'effect'
import { Headers, HttpClientRequest, HttpServerResponse } from 'effect/http'

import {
  appInstallationToken,
  asyncValue,
  cloudflareBrowserTestEnv,
  context7TestEnv,
  githubTestEnv,
  invokeProxyHandler,
  makeCloudflareBrowserTestHandler,
  makeGitHubTestHandler,
  makeInstalledOwnersAppTokenLayer,
  makeTestGatewayContext,
  monidTestEnv,
  postJsonRequest,
  projektorTestEnv,
  runPromise,
  toWebRequest,
  toWebResponse,
} from '#tests/proxy-harness.ts'

import type { FateDbFetcher } from './fatedb-proxy.ts'
import type { AuthProxyRuntime } from './gateway-middleware.ts'
import { classifyGraphQLDocument } from './graphql.ts'
import {
  httpStatusForbidden,
  httpStatusInternalServerError,
  httpStatusMethodNotAllowed,
  httpStatusOk,
} from './http-status.ts'
import { createContext7ProxyRuntime } from './workers/context7-runtime.ts'
import { createFateDbProxyRuntime } from './workers/fatedb-runtime.ts'
import { createGitHubProxyRuntime } from './workers/github-runtime.ts'
import { createMonidProxyRuntime } from './workers/monid-runtime.ts'
import { createProjektorProxyRuntime } from './workers/projektor-runtime.ts'

const isPureReadQuery = (result: ReturnType<typeof classifyGraphQLDocument>): boolean =>
  Match.value(result).pipe(
    Match.tag('PureReadQuery', () => true),
    Match.tag('RequiresAppToken', () => false),
    Match.exhaustive,
  )

const unusedNext: GatewayMiddlewareNext = async () =>
  asyncValue(toWebResponse(HttpServerResponse.text('unexpected-next', { status: httpStatusOk })))

const invokeFetch = <Env>(
  runtime: AuthProxyRuntime<Env>,
  request: HttpClientRequest.HttpClientRequest,
  env: Env,
): Effect.Effect<Response> =>
  Effect.gen(function* () {
    const webRequest = yield* toWebRequest(request)
    return yield* runPromise(async () => {
      const response = await runtime.handleFetch(webRequest, env)
      return response
    })
  })

const invokeGw = <Env>(
  runtime: AuthProxyRuntime<Env>,
  input: {
    context: GatewayMiddlewareContext
    env: Env
    next: GatewayMiddlewareNext
    request: HttpClientRequest.HttpClientRequest
  },
): Effect.Effect<Response> =>
  Effect.gen(function* () {
    const webRequest = yield* toWebRequest(input.request)
    return yield* runPromise(async () => {
      const response = await runtime.handleGateway({ ...input, request: webRequest })
      return response
    })
  })

describe('gatewayAuth enforcement across split workers', () => {
  it.effect('blocks direct fetch, null/blank-claim identity, and blank Gateway metadata across split Workers', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const githubRuntime = createGitHubProxyRuntime()
        const context7Runtime = createContext7ProxyRuntime()
        const monidRuntime = createMonidProxyRuntime()
        const projektorRuntime = createProjektorProxyRuntime()
        yield* Effect.addFinalizer(() =>
          Effect.all([
            runPromise(githubRuntime.dispose),
            runPromise(context7Runtime.dispose),
            runPromise(monidRuntime.dispose),
            runPromise(projektorRuntime.dispose),
          ]).pipe(Effect.asVoid),
        )

        const nextCalls: string[] = []
        const trackingNext: GatewayMiddlewareNext = async (forwarded) => {
          nextCalls.push(forwarded.url)
          return asyncValue(toWebResponse(HttpServerResponse.text('ok', { status: httpStatusOk })))
        }

        const directFetchResponses = yield* Effect.all([
          invokeFetch(
            githubRuntime,
            HttpClientRequest.get('https://api.github.com/repos/totto2727-org/auth-proxy'),
            githubTestEnv,
          ),
          invokeFetch(context7Runtime, HttpClientRequest.get('https://context7.com/api/v1/search'), context7TestEnv),
          invokeFetch(monidRuntime, HttpClientRequest.get('https://api.monid.ai/v1/monitors'), monidTestEnv),
          invokeFetch(
            projektorRuntime,
            HttpClientRequest.get('https://projektor-api.totto2727.dev/v1/issues'),
            projektorTestEnv,
          ),
        ])

        const unauthGatewayResponses = yield* Effect.all([
          invokeGw(projektorRuntime, {
            context: makeTestGatewayContext(async () => asyncValue(Option.getOrNull(Option.none())), {
              host: 'projektor-api.totto2727.dev',
            }),
            env: projektorTestEnv,
            next: trackingNext,
            request: HttpClientRequest.get('https://projektor-api.totto2727.dev/v1/issues'),
          }),
          invokeGw(projektorRuntime, {
            context: makeTestGatewayContext(async () => asyncValue({ email: '   ' }), {
              host: 'projektor-api.totto2727.dev',
            }),
            env: projektorTestEnv,
            next: trackingNext,
            request: HttpClientRequest.get('https://projektor-api.totto2727.dev/v1/issues'),
          }),
          invokeGw(githubRuntime, {
            context: makeTestGatewayContext(undefined, { accountId: '   ', host: 'api.github.com', policyId: '' }),
            env: githubTestEnv,
            next: trackingNext,
            request: HttpClientRequest.get('https://api.github.com/repos/totto2727-org/auth-proxy'),
          }),
        ])

        expect(directFetchResponses.map((res) => res.status)).toStrictEqual(
          directFetchResponses.map(() => httpStatusForbidden),
        )
        expect(unauthGatewayResponses.map((res) => res.status)).toStrictEqual(
          unauthGatewayResponses.map(() => httpStatusForbidden),
        )
        expect(nextCalls).toStrictEqual([])
      }),
    ),
  )
})

describe('gateway host and TLS SNI binding', () => {
  it.effect('rejects Gateway host or TLS SNI mismatch against request URL host', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const runtime = createProjektorProxyRuntime()
        yield* Effect.addFinalizer(() => runPromise(runtime.dispose))

        const hostMismatch = yield* invokeGw(runtime, {
          context: makeTestGatewayContext(undefined, { host: 'github.com' }),
          env: projektorTestEnv,
          next: unusedNext,
          request: HttpClientRequest.get('https://projektor-api.totto2727.dev/v1/issues'),
        })
        const sniMismatch = yield* invokeGw(runtime, {
          context: makeTestGatewayContext(undefined, { host: 'projektor-api.totto2727.dev', sni: 'context7.com' }),
          env: projektorTestEnv,
          next: unusedNext,
          request: HttpClientRequest.get('https://projektor-api.totto2727.dev/v1/issues'),
        })

        expect([hostMismatch.status, sniMismatch.status]).toStrictEqual([httpStatusForbidden, httpStatusForbidden])
      }),
    ),
  )
})

describe('graphQL AST classification and target binding', () => {
  it.effect('blocks CR-smuggled mutations, decoy variables.owner, and multi-owner mutations', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { captured, handler } = yield* makeGitHubTestHandler(
          makeInstalledOwnersAppTokenLayer(['totto2727-org', 'totto2727']),
        )

        const crSmuggledMutation =
          '# comment\rmutation\n{ addComment(input: { subjectId: "R_external_node", body: "x" }) { clientMutationId } }'
        const blockedMutations = [
          { query: crSmuggledMutation },
          {
            query: 'mutation { addComment(input: { subjectId: "R_external_node", body: "x" }) { clientMutationId } }',
            variables: { owner: 'totto2727-org' },
          },
          {
            query:
              'mutation($subjectId: ID!) { addComment(input: { subjectId: $subjectId, body: "x" }) { clientMutationId } }',
            variables: { owner: 'totto2727-org', subjectId: 'R_external_node' },
          },
          {
            query:
              'mutation { a: addComment(input: { subjectId: "R_allowed_node", body: "a" }) { clientMutationId } b: addComment(input: { subjectId: "R_external_node", body: "b" }) { clientMutationId } }',
          },
          {
            query:
              'mutation { a: createIssue(input: { owner: "totto2727-org" }) { clientMutationId } b: createIssue(input: { owner: "totto2727" }) { clientMutationId } }',
          },
        ]

        const blockedStatuses = yield* Effect.forEach(blockedMutations, (body) =>
          invokeProxyHandler(handler, postJsonRequest('https://api.github.com/graphql', body)).pipe(
            Effect.map((res) => res.status),
          ),
        )

        const readQueries = [
          {
            query: 'query { repository(owner: "external-org", name: "repo") { id } }',
            variables: { owner: 'totto2727-org' },
          },
          {
            query:
              'query { a: repository(owner: "totto2727-org", name: "auth-proxy") { id } b: repository(owner: "torvalds", name: "linux") { id } }',
          },
          { query: 'query { repository(owner: "totto2727-org", name: "auth-proxy") { id } }' },
        ]
        const readStatuses = yield* Effect.forEach(readQueries, (body) =>
          invokeProxyHandler(handler, postJsonRequest('https://api.github.com/graphql', body)).pipe(
            Effect.map((res) => res.status),
          ),
        )
        const forwarded = yield* Ref.get(captured)

        expect(isPureReadQuery(classifyGraphQLDocument(crSmuggledMutation))).toBe(false)
        expect(blockedStatuses).toStrictEqual(blockedMutations.map(() => httpStatusForbidden))
        expect(readStatuses).toStrictEqual(readQueries.map(() => httpStatusOk))
        expect(forwarded.map((entry) => entry.authorization)).toStrictEqual([
          'Bearer ghp_public_readonly_token',
          'Bearer ghp_public_readonly_token',
          `Bearer ${appInstallationToken}`,
        ])
      }),
    ),
  )
})

describe('path normalization, accountId, and HTTP method validation', () => {
  it.effect('blocks normalized dot-dot traversal, mismatched/missing accountId, and unknown HTTP methods', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const browser = yield* makeCloudflareBrowserTestHandler(undefined, cloudflareBrowserTestEnv)
        const browserMissingAccount = yield* makeCloudflareBrowserTestHandler(undefined, {
          CLOUDFLARE_ACCOUNT_ID: undefined,
          CLOUDFLARE_BROWSER_RUN_TOKEN: 'cf-browser-token',
        })
        const github = yield* makeGitHubTestHandler()

        const responses = yield* Effect.all([
          invokeProxyHandler(
            browser.handler,
            HttpClientRequest.get(
              'https://browser-api.totto2727.dev/client/v4/accounts/acct-1/browser-rendering/../../../../user/tokens/verify',
            ),
          ),
          invokeProxyHandler(
            browser.handler,
            HttpClientRequest.get(
              'https://browser-api.totto2727.dev/client/v4/accounts/acct-1/browser-rendering/%2e%2e/%2e%2e/%2e%2e/%2e%2e/user/tokens/verify',
            ),
          ),
          invokeProxyHandler(
            browser.handler,
            HttpClientRequest.post(
              'https://browser-api.totto2727.dev/client/v4/accounts/other-account/browser-rendering/markdown',
            ),
          ),
          invokeProxyHandler(
            browserMissingAccount.handler,
            HttpClientRequest.post(
              'https://browser-api.totto2727.dev/client/v4/accounts/acct-1/browser-rendering/markdown',
            ),
          ),
          browser.invokeWithMethod(
            'PROPFIND',
            'https://browser-api.totto2727.dev/client/v4/accounts/acct-1/browser-rendering/content',
          ),
          invokeProxyHandler(
            github.handler,
            postJsonRequest('https://api.github.com/repos/totto2727-org/auth-proxy/../../other-org/victim/issues', {
              title: 'blocked',
            }),
          ),
          invokeProxyHandler(
            github.handler,
            postJsonRequest(
              'https://api.github.com/repos/totto2727-org/auth-proxy/%2e%2e/%2e%2e/other-org/victim/issues',
              { title: 'blocked' },
            ),
          ),
        ])

        expect(responses.map((res) => res.status)).toStrictEqual([
          httpStatusForbidden,
          httpStatusForbidden,
          httpStatusForbidden,
          httpStatusInternalServerError,
          httpStatusMethodNotAllowed,
          httpStatusForbidden,
          httpStatusForbidden,
        ])
        expect(yield* Ref.get(browser.captured)).toStrictEqual([])
        expect(yield* Ref.get(github.captured)).toStrictEqual([])
      }),
    ),
  )

  it.effect('preserves legitimate GitHub compare ranges and encoded branch slashes', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const github = yield* makeGitHubTestHandler()
        const requests = [
          HttpClientRequest.get('https://api.github.com/repos/totto2727-org/auth-proxy/compare/v1.0..v2.0'),
          HttpClientRequest.get('https://api.github.com/repos/totto2727-org/auth-proxy/compare/main...feat'),
          HttpClientRequest.get('https://api.github.com/repos/totto2727-org/auth-proxy/branches/feat%2Ffoo'),
        ]

        const statuses = yield* Effect.forEach(requests, (request) =>
          invokeProxyHandler(github.handler, request).pipe(Effect.map((res) => res.status)),
        )
        const forwarded = yield* Ref.get(github.captured)

        expect(statuses).toStrictEqual(requests.map(() => httpStatusOk))
        expect(forwarded.map((entry) => entry.authorization)).toStrictEqual(
          requests.map(() => `Bearer ${appInstallationToken}`),
        )
      }),
    ),
  )
})

describe('fatedb service binding header sanitization', () => {
  it.effect('strips trust-boundary and hop-by-hop headers before calling FATEDB Service Binding', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const seenHeaders: Headers.Headers[] = []
        const fatedb: FateDbFetcher = {
          fetch: async (_input, init) => {
            seenHeaders.push(Headers.fromInput(init?.headers))
            return asyncValue(toWebResponse(HttpServerResponse.text('ok', { status: httpStatusOk })))
          },
        }
        const fatedbEnv = { FATEDB: fatedb }
        const runtime = createFateDbProxyRuntime()
        yield* Effect.addFinalizer(() => runPromise(runtime.dispose))

        const response = yield* invokeGw(runtime, {
          context: makeTestGatewayContext(undefined, { host: 'fatedb-api.totto2727.dev' }),
          env: fatedbEnv,
          next: unusedNext,
          request: HttpClientRequest.post('https://fatedb-api.totto2727.dev/api/graphs/default/query').pipe(
            HttpClientRequest.setHeaders({
              authorization: 'Bearer spoofed-client-token',
              'cf-access-jwt-assertion': 'spoofed-jwt',
              'cf-connecting-ip': '198.51.100.1',
              connection: 'keep-alive, x-custom-hop',
              'x-custom-hop': 'drop-me',
              'x-forwarded-for': '198.51.100.1',
            }),
            HttpClientRequest.bodyText('{"query":"item(E,V)"}', 'application/json'),
          ),
        })
        const missingBindingRes = yield* invokeGw(runtime, {
          context: makeTestGatewayContext(undefined, { host: 'fatedb-api.totto2727.dev' }),
          env: { FATEDB: undefined },
          next: unusedNext,
          request: HttpClientRequest.post('https://fatedb-api.totto2727.dev/api/graphs/default/query').pipe(
            HttpClientRequest.bodyText('{"query":"item(E,V)"}', 'application/json'),
          ),
        })
        const [forwardedHeaders] = seenHeaders

        expect([response.status, missingBindingRes.status]).toStrictEqual([httpStatusOk, httpStatusInternalServerError])
        expect({
          authorization: forwardedHeaders?.['authorization'],
          cfAccessJwt: forwardedHeaders?.['cf-access-jwt-assertion'],
          cfConnectingIp: forwardedHeaders?.['cf-connecting-ip'],
          connection: forwardedHeaders?.['connection'],
          contentType: forwardedHeaders?.['content-type'],
          xCustomHop: forwardedHeaders?.['x-custom-hop'],
          xForwardedFor: forwardedHeaders?.['x-forwarded-for'],
        }).toStrictEqual({
          authorization: undefined,
          cfAccessJwt: undefined,
          cfConnectingIp: undefined,
          connection: undefined,
          contentType: 'application/json',
          xCustomHop: undefined,
          xForwardedFor: undefined,
        })
      }),
    ),
  )
})
