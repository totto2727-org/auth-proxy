import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { describe, expect, it } from '@effect/vitest'
import { Data, Effect, Option, Ref } from 'effect'
import { Headers, HttpClientRequest, HttpServerResponse } from 'effect/http'

import {
  cloudflareBrowserTestEnv,
  expectedBasic,
  invokeProxyHandler,
  makeCloudflareBrowserGatewayTestRuntime,
  makeCloudflareBrowserTestHandler,
  makeContext7TestHandler,
  makeGitHubTestHandler,
  makeMonidTestHandler,
  makeProjektorTestHandler,
  makeTestGatewayContext,
  postJsonRequest,
  projektorTestEnv,
  readFetchInitBody,
  resolveFetchInputUrl,
  runPromise,
  toWebRequest,
  toWebResponse,
} from '#tests/proxy-harness.ts'

import type { FateDbFetcher } from './fatedb-proxy.ts'
import type { AuthProxyRuntime } from './gateway-middleware.ts'
import { httpStatusForbidden, httpStatusOk } from './http-status.ts'
import { createFateDbProxyRuntime } from './workers/fatedb-runtime.ts'
import { createProjektorProxyRuntime } from './workers/projektor-runtime.ts'

const firstIndex = 0
const zeroCalls = 0
const singleCall = 1

class TestIdentityLookupError extends Data.TaggedError('TestIdentityLookupError')<{
  message: string
}> {}

interface InvokeGatewayInput<Env> {
  context?: GatewayMiddlewareContext | undefined
  env: Env
  next: GatewayMiddlewareNext
  request: HttpClientRequest.HttpClientRequest
  runtime: AuthProxyRuntime<Env>
}

const invokeGateway = <Env>({
  context,
  env,
  next,
  request,
  runtime,
}: InvokeGatewayInput<Env>): Effect.Effect<Response> =>
  Effect.gen(function* () {
    const webRequest = yield* toWebRequest(request)
    return yield* runPromise(async () => {
      const response = await runtime.handleGateway({
        context: context ?? makeTestGatewayContext(),
        env,
        next,
        request: webRequest,
      })
      return response
    })
  })

const invokeRuntimeFetch = <Env>(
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

const makeFateDbRequest = (): HttpClientRequest.HttpClientRequest =>
  HttpClientRequest.post('https://fatedb-api.totto2727.dev/api/graphs/default/query').pipe(
    HttpClientRequest.bodyText('{"query":"item(E, V)"}', 'application/json'),
  )

const readResponseText = (response: Response): Effect.Effect<string> =>
  runPromise(async () => {
    const text = await response.text()
    return text
  })

const unusedGatewayNext: GatewayMiddlewareNext = async () => {
  const response = await Promise.resolve(
    toWebResponse(HttpServerResponse.text('unexpected-next', { status: httpStatusForbidden })),
  )
  return response
}

const makeAuthedRequest = (url: string, method: 'GET' | 'POST'): HttpClientRequest.HttpClientRequest =>
  HttpClientRequest.make(method)(url).pipe(HttpClientRequest.setHeader('authorization', 'Bearer dummy-client-token'))

describe('single-token workers', () => {
  it.effect('isolates each single-token Worker to its own secret and host(s), rejecting all other hosts', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const cloudflareBrowser = yield* makeCloudflareBrowserTestHandler()
        const context7 = yield* makeContext7TestHandler()
        const monid = yield* makeMonidTestHandler()
        const projektor = yield* makeProjektorTestHandler()

        const okResponses = yield* Effect.all([
          invokeProxyHandler(
            cloudflareBrowser.handler,
            makeAuthedRequest(
              'https://browser-api.totto2727.dev/client/v4/accounts/acct-1/browser-rendering/content',
              'POST',
            ),
          ),
          invokeProxyHandler(context7.handler, makeAuthedRequest('https://context7.com/api/v1/search', 'GET')),
          invokeProxyHandler(context7.handler, makeAuthedRequest('https://mcp.context7.com/mcp', 'POST')),
          invokeProxyHandler(monid.handler, makeAuthedRequest('https://api.monid.ai/v1/monitors', 'GET')),
          invokeProxyHandler(
            projektor.handler,
            makeAuthedRequest('https://projektor-api.totto2727.dev/v1/issues', 'POST'),
          ),
          invokeProxyHandler(projektor.handler, HttpClientRequest.get('https://auth-proxy-projektor.internal/_health')),
        ])
        const rejectedResponses = yield* Effect.all([
          invokeProxyHandler(
            cloudflareBrowser.handler,
            HttpClientRequest.get('https://browser-api.totto2727.dev/client/v4/user/tokens/verify'),
          ),
          invokeProxyHandler(
            cloudflareBrowser.handler,
            HttpClientRequest.post('https://api.cloudflare.com/client/v4/accounts/acct-1/browser-rendering/markdown'),
          ),
          invokeProxyHandler(
            cloudflareBrowser.handler,
            HttpClientRequest.get('https://github.com/totto2727-org/auth-proxy'),
          ),
          invokeProxyHandler(context7.handler, HttpClientRequest.get('https://api.monid.ai/v1/monitors')),
          invokeProxyHandler(monid.handler, HttpClientRequest.post('https://projektor-api.totto2727.dev/v1/issues')),
          invokeProxyHandler(projektor.handler, HttpClientRequest.get('https://fatedb-api.totto2727.dev/api/graphs')),
        ])

        expect(okResponses.map((response) => response.status)).toStrictEqual(okResponses.map(() => httpStatusOk))
        expect(rejectedResponses.map((response) => response.status)).toStrictEqual(
          rejectedResponses.map(() => httpStatusForbidden),
        )
        expect({
          cloudflareBrowser: (yield* Ref.get(cloudflareBrowser.captured)).map((item) => item.authorization),
          context7: (yield* Ref.get(context7.captured)).map((item) => item.authorization),
          monid: (yield* Ref.get(monid.captured)).map((item) => item.authorization),
          projektor: (yield* Ref.get(projektor.captured)).map((item) => item.authorization),
        }).toStrictEqual({
          cloudflareBrowser: ['Bearer cf-browser-token'],
          context7: ['Bearer ctx7-token', 'Bearer ctx7-token'],
          monid: ['Bearer monid-token'],
          projektor: ['Bearer projektor-token'],
        })
      }),
    ),
  )
})

describe('gateway middleware streaming', () => {
  it.effect('streams request and response bodies transparently through GatewayMiddleware next()', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const capturedNext: { authorization: string | undefined; bodyText: string } = {
          authorization: undefined,
          bodyText: '',
        }
        const chunkPayload = 'streaming-projektor-request'
        const responsePayload = 'streaming-projektor-response'

        const runtime = createProjektorProxyRuntime()
        yield* Effect.addFinalizer(() => runPromise(runtime.dispose))

        const request = HttpClientRequest.post('https://projektor-api.totto2727.dev/v1/issues').pipe(
          HttpClientRequest.bodyText(chunkPayload, 'application/json'),
        )

        const response = yield* invokeGateway({
          context: makeTestGatewayContext(undefined, { host: 'projektor-api.totto2727.dev' }),
          env: projektorTestEnv,
          next: async (forwardedRequest) => {
            capturedNext.authorization = forwardedRequest.headers.get('authorization') ?? undefined
            capturedNext.bodyText = await forwardedRequest.text()
            return toWebResponse(
              HttpServerResponse.text(responsePayload, {
                contentType: 'application/json',
                status: httpStatusOk,
              }),
            )
          },
          request,
          runtime,
        })
        const responseText = yield* readResponseText(response)

        expect(response.status).toBe(httpStatusOk)
        expect(responseText).toBe(responsePayload)
        expect(capturedNext.authorization).toBe('Bearer projektor-token')
        expect(capturedNext.bodyText).toBe(chunkPayload)
      }),
    ),
  )
})

describe('auth-proxy-github git proxy', () => {
  it.effect(
    'separates GitHub git-receive-pack (App) and git-upload-pack (public read-only), blocking external push',
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const { captured, handler } = yield* makeGitHubTestHandler()

          const allowedRequests = [
            HttpClientRequest.get('https://github.com/totto2727-org/auth-proxy.git/info/refs?service=git-receive-pack'),
            HttpClientRequest.post('https://github.com/totto2727-org/auth-proxy.git/git-receive-pack').pipe(
              HttpClientRequest.bodyText('pack-stream-payload'),
            ),
            HttpClientRequest.get('https://github.com/torvalds/linux.git/info/refs?service=git-upload-pack'),
            HttpClientRequest.post('https://github.com/torvalds/linux.git/git-upload-pack').pipe(
              HttpClientRequest.bodyText('want-stream-payload'),
            ),
          ]

          const statuses = yield* Effect.forEach(allowedRequests, (request) =>
            invokeProxyHandler(handler, request).pipe(Effect.map((response) => response.status)),
          )
          const blockedExternalPush = yield* invokeProxyHandler(
            handler,
            HttpClientRequest.post('https://github.com/torvalds/linux.git/git-receive-pack').pipe(
              HttpClientRequest.bodyText('evil'),
            ),
          )
          const blockedGithubWrite = yield* invokeProxyHandler(
            handler,
            HttpClientRequest.post('https://github.com/totto2727-org/auth-proxy/settings').pipe(
              HttpClientRequest.bodyText('x'),
            ),
          )
          const forwarded = yield* Ref.get(captured)

          expect(statuses).toStrictEqual([httpStatusOk, httpStatusOk, httpStatusOk, httpStatusOk])
          expect([blockedExternalPush.status, blockedGithubWrite.status]).toStrictEqual([
            httpStatusForbidden,
            httpStatusForbidden,
          ])
          expect(forwarded.map((item) => item.authorization)).toStrictEqual([
            expectedBasic('ghs_app_installation_token'),
            expectedBasic('ghs_app_installation_token'),
            expectedBasic('ghp_public_readonly_token'),
            expectedBasic('ghp_public_readonly_token'),
          ])
          expect(forwarded.map((item) => item.bodyText)).toStrictEqual([
            '',
            'pack-stream-payload',
            '',
            'want-stream-payload',
          ])
        }),
      ),
  )
})

describe('auth-proxy-github rest proxy', () => {
  it.effect('enforces GitHub REST write isolation and blocks external writes', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { captured, handler } = yield* makeGitHubTestHandler()

        const externalRead = yield* invokeProxyHandler(
          handler,
          HttpClientRequest.get('https://api.github.com/repos/external-org/repo').pipe(
            HttpClientRequest.setHeader('authorization', 'token ghp_dummy_gh_cli_token'),
          ),
        )
        const allowedWrite = yield* invokeProxyHandler(
          handler,
          postJsonRequest('https://api.github.com/repos/totto2727-org/auth-proxy/issues', { title: 'Test' }),
        )
        const allowedOrgWrite = yield* invokeProxyHandler(
          handler,
          postJsonRequest('https://api.github.com/orgs/totto2727-org/repos', { name: 'new-repo' }),
        )
        const allowedUpload = yield* invokeProxyHandler(
          handler,
          HttpClientRequest.post('https://uploads.github.com/repos/totto2727-org/auth-proxy/releases/1/assets').pipe(
            HttpClientRequest.bodyText('binary-asset'),
          ),
        )
        const blockedExternalWrite = yield* invokeProxyHandler(
          handler,
          postJsonRequest('https://api.github.com/repos/external-org/repo/issues', { title: 'Blocked' }),
        )
        const blockedExternalOrgWrite = yield* invokeProxyHandler(
          handler,
          postJsonRequest('https://api.github.com/orgs/external-org/repos', { name: 'Blocked' }),
        )
        const blockedUserWrite = yield* invokeProxyHandler(
          handler,
          postJsonRequest('https://api.github.com/user/repos', { name: 'nope' }),
        )
        const forwarded = yield* Ref.get(captured)

        expect([externalRead.status, allowedWrite.status, allowedOrgWrite.status, allowedUpload.status]).toStrictEqual([
          httpStatusOk,
          httpStatusOk,
          httpStatusOk,
          httpStatusOk,
        ])
        expect([blockedExternalWrite.status, blockedExternalOrgWrite.status, blockedUserWrite.status]).toStrictEqual([
          httpStatusForbidden,
          httpStatusForbidden,
          httpStatusForbidden,
        ])
        expect(forwarded.map((item) => item.authorization)).toStrictEqual([
          'Bearer ghp_public_readonly_token',
          'Bearer ghs_app_installation_token',
          'Bearer ghs_app_installation_token',
          'Bearer ghs_app_installation_token',
        ])
      }),
    ),
  )
})

describe('auth-proxy-github graphql proxy', () => {
  it.effect(
    'routes pure read queries to public read-only token, resolves mutation node owners via HttpClient, and blocks external mutations',
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const { captured, handler } = yield* makeGitHubTestHandler()
          const queryBody = { query: 'query { viewer { login } }' }
          const mutationByNode = {
            query: 'mutation($id: ID!) { addComment(input: { subjectId: $id, body: "ok" }) { clientMutationId } }',
            variables: { id: 'R_allowed_node' },
          }
          const mutationExternalNode = {
            query: 'mutation($id: ID!) { addComment(input: { subjectId: $id, body: "nope" }) { clientMutationId } }',
            variables: { id: 'R_external_node' },
          }
          const mutationUnknown = {
            query: 'mutation { addComment(input: { subjectId: "unknown", body: "x" }) { clientMutationId } }',
          }

          const readRes = yield* invokeProxyHandler(
            handler,
            postJsonRequest('https://api.github.com/graphql', queryBody),
          )
          const allowedMutRes = yield* invokeProxyHandler(
            handler,
            postJsonRequest('https://api.github.com/graphql', mutationByNode),
          )
          const blockedExtRes = yield* invokeProxyHandler(
            handler,
            postJsonRequest('https://api.github.com/graphql', mutationExternalNode),
          )
          const blockedUnknownRes = yield* invokeProxyHandler(
            handler,
            postJsonRequest('https://api.github.com/graphql', mutationUnknown),
          )
          const forwarded = yield* Ref.get(captured)

          expect([readRes.status, allowedMutRes.status]).toStrictEqual([httpStatusOk, httpStatusOk])
          expect([blockedExtRes.status, blockedUnknownRes.status]).toStrictEqual([
            httpStatusForbidden,
            httpStatusForbidden,
          ])
          expect(forwarded.map((item) => item.authorization)).toStrictEqual([
            'Bearer ghp_public_readonly_token',
            'Bearer ghs_app_installation_token',
          ])
        }),
      ),
  )
})

describe('auth-proxy-github health and host isolation', () => {
  it.effect(
    'injects GitHub public read-only token on github.com GET, serves /_health, and fails closed for non-GitHub hosts',
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const { captured, handler } = yield* makeGitHubTestHandler()

          const githubGet = yield* invokeProxyHandler(
            handler,
            HttpClientRequest.get('https://github.com/totto2727-org/auth-proxy').pipe(
              HttpClientRequest.setHeader('authorization', 'Basic ZHVtbXk6ZHVtbXk='),
            ),
          )
          const health = yield* invokeProxyHandler(
            handler,
            HttpClientRequest.get('https://auth-proxy-github.internal/_health'),
          )
          const rejectedHosts = [
            HttpClientRequest.get('https://fatedb-api.totto2727.dev/api/graphs'),
            HttpClientRequest.get('https://projektor-api.totto2727.dev/v1/issues'),
            HttpClientRequest.get('https://context7.com/api/v1/search'),
            HttpClientRequest.get('https://example.com/anything'),
          ]
          const rejectedStatuses = yield* Effect.forEach(rejectedHosts, (request) =>
            invokeProxyHandler(handler, request).pipe(Effect.map((response) => response.status)),
          )
          const forwarded = yield* Ref.get(captured)

          expect([githubGet.status, health.status]).toStrictEqual([httpStatusOk, httpStatusOk])
          expect(rejectedStatuses).toStrictEqual(rejectedHosts.map(() => httpStatusForbidden))
          expect(forwarded[firstIndex]?.authorization).toBe(expectedBasic('ghp_public_readonly_token'))
        }),
      ),
  )
})

const makeBrowserMarkdownRequest = (): HttpClientRequest.HttpClientRequest =>
  HttpClientRequest.post(
    'https://browser-api.totto2727.dev/client/v4/accounts/acct-1/browser-rendering/markdown?cacheTTL=60',
  ).pipe(
    HttpClientRequest.setHeader('authorization', 'Bearer dummy-client-token'),
    HttpClientRequest.bodyText('{"url":"https://example.com"}', 'application/json'),
  )

describe('auth-proxy-cloudflare-browser worker', () => {
  it.effect(
    'forwards authenticated browser-api.totto2727.dev requests directly to api.cloudflare.com without calling next() and rejects unauthenticated or non-browser paths',
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const { captured, runtime } = yield* makeCloudflareBrowserGatewayTestRuntime()
          const nextCalls: string[] = []
          const trackingNext: GatewayMiddlewareNext = async (forwarded) => {
            nextCalls.push(forwarded.url)
            const response = await Promise.resolve(
              toWebResponse(HttpServerResponse.text('unexpected-next', { status: httpStatusForbidden })),
            )
            return response
          }

          const directFetchRes = yield* invokeRuntimeFetch(
            runtime,
            makeBrowserMarkdownRequest(),
            cloudflareBrowserTestEnv,
          )
          const unauthGatewayRes = yield* invokeGateway({
            context: makeTestGatewayContext(async () => {
              const none = await Promise.resolve(Option.getOrNull(Option.none()))
              return none
            }),
            env: cloudflareBrowserTestEnv,
            next: trackingNext,
            request: makeBrowserMarkdownRequest(),
            runtime,
          })
          const blockedPathRes = yield* invokeGateway({
            context: makeTestGatewayContext(),
            env: cloudflareBrowserTestEnv,
            next: trackingNext,
            request: HttpClientRequest.get('https://browser-api.totto2727.dev/client/v4/user/tokens/verify'),
            runtime,
          })
          const allowedRes = yield* invokeGateway({
            context: makeTestGatewayContext(undefined, { host: 'browser-api.totto2727.dev' }),
            env: cloudflareBrowserTestEnv,
            next: trackingNext,
            request: makeBrowserMarkdownRequest(),
            runtime,
          })
          const responseText = yield* readResponseText(allowedRes)
          const forwarded = yield* Ref.get(captured)

          expect([
            directFetchRes.status,
            unauthGatewayRes.status,
            blockedPathRes.status,
            allowedRes.status,
          ]).toStrictEqual([httpStatusForbidden, httpStatusForbidden, httpStatusForbidden, httpStatusOk])
          expect(nextCalls).toHaveLength(zeroCalls)
          expect(forwarded).toStrictEqual([
            {
              authorization: 'Bearer cf-browser-token',
              bodyText: '{"url":"https://example.com"}',
              method: 'POST',
              url: 'https://api.cloudflare.com/client/v4/accounts/acct-1/browser-rendering/markdown?cacheTTL=60',
            },
          ])
          expect(responseText).toBe('cloudflare-upstream-ok')
        }),
      ),
  )
})

const makeMockFateDbFetcher = (
  captured: { authorization: string | undefined; bodyText: string; method: string; url: string }[],
): FateDbFetcher => ({
  fetch: async (input, init) => {
    const headers = Headers.fromInput(init?.headers)
    const bodyText = await readFetchInitBody(init?.body)
    captured.push({
      authorization: headers['authorization'],
      bodyText,
      method: init?.method ?? 'GET',
      url: resolveFetchInputUrl(input),
    })
    return toWebResponse(HttpServerResponse.text('fatedb-response', { status: httpStatusOk }))
  },
})

describe('auth-proxy-fatedb worker', () => {
  it.effect(
    'blocks direct fetch, unauthenticated Gateway, and non-FateDB hosts, and passes authenticated WARP traffic to FATEDB without tokens',
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const captured: { authorization: string | undefined; bodyText: string; method: string; url: string }[] = []
          const fatedbEnv = { FATEDB: makeMockFateDbFetcher(captured) }
          const runtime = createFateDbProxyRuntime()
          yield* Effect.addFinalizer(() => runPromise(runtime.dispose))

          const health = yield* invokeRuntimeFetch(
            runtime,
            HttpClientRequest.get('https://auth-proxy-fatedb.internal/_health'),
            fatedbEnv,
          )
          const directFetchRes = yield* invokeRuntimeFetch(runtime, makeFateDbRequest(), fatedbEnv)
          const unauthenticatedGatewayRes = yield* invokeGateway({
            context: makeTestGatewayContext(async () => {
              const none = await Promise.resolve(Option.getOrNull(Option.none()))
              return none
            }),
            env: fatedbEnv,
            next: unusedGatewayNext,
            request: makeFateDbRequest(),
            runtime,
          })
          const failedIdentityGatewayRes = yield* invokeGateway({
            context: makeTestGatewayContext(async () => {
              await Promise.resolve()
              throw new TestIdentityLookupError({ message: 'identity lookup failed' })
            }),
            env: fatedbEnv,
            next: unusedGatewayNext,
            request: makeFateDbRequest(),
            runtime,
          })
          const otherHostGatewayRes = yield* invokeGateway({
            context: makeTestGatewayContext(),
            env: fatedbEnv,
            next: unusedGatewayNext,
            request: HttpClientRequest.get('https://github.com/totto2727-org/auth-proxy'),
            runtime,
          })
          const countBeforeAuth = captured.length

          const authenticatedGatewayRes = yield* invokeGateway({
            context: makeTestGatewayContext(),
            env: fatedbEnv,
            next: unusedGatewayNext,
            request: makeFateDbRequest(),
            runtime,
          })
          const responseText = yield* readResponseText(authenticatedGatewayRes)

          expect([
            health.status,
            directFetchRes.status,
            unauthenticatedGatewayRes.status,
            failedIdentityGatewayRes.status,
            otherHostGatewayRes.status,
            authenticatedGatewayRes.status,
          ]).toStrictEqual([
            httpStatusOk,
            httpStatusForbidden,
            httpStatusForbidden,
            httpStatusForbidden,
            httpStatusForbidden,
            httpStatusOk,
          ])
          expect(countBeforeAuth).toBe(zeroCalls)
          expect(captured).toHaveLength(singleCall)
          expect(captured[firstIndex]).toStrictEqual({
            authorization: undefined,
            bodyText: '{"query":"item(E, V)"}',
            method: 'POST',
            url: 'https://fatedb-api.totto2727.dev/api/graphs/default/query',
          })
          expect(responseText).toBe('fatedb-response')
        }),
      ),
  )
})
