import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { describe, expect, it } from '@effect/vitest'
import { Data, Effect, Option, Ref } from 'effect'

import {
  cloudflareBrowserTestEnv,
  expectedBasic,
  invokeWebHandler,
  makeCloudflareBrowserGatewayTestRuntime,
  makeCloudflareBrowserTestHandler,
  makeContext7TestHandler,
  makeGitHubTestHandler,
  makeMonidTestHandler,
  makeProjektorTestHandler,
  makeTestGatewayContext,
  projektorTestEnv,
  runPromise,
} from '#tests/proxy-harness.ts'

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
  request: Request
  runtime: AuthProxyRuntime<Env>
}

const invokeGateway = <Env>({
  context,
  env,
  next,
  request,
  runtime,
}: InvokeGatewayInput<Env>): Effect.Effect<Response> =>
  runPromise(async () => {
    const response = await runtime.handleGateway({
      context: context ?? makeTestGatewayContext(),
      env,
      next,
      request,
    })
    return response
  })

const invokeRuntimeFetch = <Env>(runtime: AuthProxyRuntime<Env>, request: Request, env: Env): Effect.Effect<Response> =>
  runPromise(async () => {
    const response = await runtime.handleFetch(request, env)
    return response
  })

const makeFateDbRequest = (): Request =>
  new Request('https://fatedb-api.totto2727.dev/api/graphs/default/query', {
    body: '{"query":"item(E, V)"}',
    headers: { 'content-type': 'application/json' },
    method: 'POST',
  })

const readResponseText = (response: Response): Effect.Effect<string> =>
  runPromise(async () => {
    const text = await response.text()
    return text
  })

const unusedGatewayNext: GatewayMiddlewareNext = async () => {
  const response = await Promise.resolve(new Response('unexpected-next', { status: httpStatusForbidden }))
  return response
}

const makeAuthedRequest = (url: string, method: string): Request =>
  new Request(url, { headers: { authorization: 'Bearer dummy-client-token' }, method })

describe('single-token workers', () => {
  it.effect('isolates each single-token Worker to its own secret and host(s), rejecting all other hosts', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const cloudflareBrowser = yield* makeCloudflareBrowserTestHandler()
        const context7 = yield* makeContext7TestHandler()
        const monid = yield* makeMonidTestHandler()
        const projektor = yield* makeProjektorTestHandler()

        const okResponses = yield* Effect.all([
          invokeWebHandler(
            cloudflareBrowser.handler,
            makeAuthedRequest(
              'https://browser-api.totto2727.dev/client/v4/accounts/acct-1/browser-rendering/content',
              'POST',
            ),
          ),
          invokeWebHandler(context7.handler, makeAuthedRequest('https://context7.com/api/v1/search', 'GET')),
          invokeWebHandler(context7.handler, makeAuthedRequest('https://mcp.context7.com/mcp', 'POST')),
          invokeWebHandler(monid.handler, makeAuthedRequest('https://api.monid.ai/v1/monitors', 'GET')),
          invokeWebHandler(
            projektor.handler,
            makeAuthedRequest('https://projektor-api.totto2727.dev/v1/issues', 'POST'),
          ),
          invokeWebHandler(projektor.handler, new Request('https://auth-proxy-projektor.internal/_health')),
        ])
        const rejectedResponses = yield* Effect.all([
          invokeWebHandler(
            cloudflareBrowser.handler,
            new Request('https://browser-api.totto2727.dev/client/v4/user/tokens/verify'),
          ),
          invokeWebHandler(
            cloudflareBrowser.handler,
            new Request('https://api.cloudflare.com/client/v4/accounts/acct-1/browser-rendering/markdown', {
              method: 'POST',
            }),
          ),
          invokeWebHandler(cloudflareBrowser.handler, new Request('https://github.com/totto2727-org/auth-proxy')),
          invokeWebHandler(context7.handler, new Request('https://api.monid.ai/v1/monitors')),
          invokeWebHandler(
            monid.handler,
            new Request('https://projektor-api.totto2727.dev/v1/issues', { method: 'POST' }),
          ),
          invokeWebHandler(projektor.handler, new Request('https://fatedb-api.totto2727.dev/api/graphs')),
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

        const request = new Request('https://projektor-api.totto2727.dev/v1/issues', {
          body: chunkPayload,
          headers: { 'content-type': 'application/json' },
          method: 'POST',
        })

        const response = yield* invokeGateway({
          context: makeTestGatewayContext(undefined, { host: 'projektor-api.totto2727.dev' }),
          env: projektorTestEnv,
          next: async (forwardedRequest) => {
            capturedNext.authorization = forwardedRequest.headers.get('authorization') ?? undefined
            capturedNext.bodyText = await forwardedRequest.text()
            return new Response(responsePayload, {
              headers: { 'content-type': 'application/json' },
              status: httpStatusOk,
            })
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
            new Request('https://github.com/totto2727-org/auth-proxy.git/info/refs?service=git-receive-pack'),
            new Request('https://github.com/totto2727-org/auth-proxy.git/git-receive-pack', {
              body: 'pack-stream-payload',
              method: 'POST',
            }),
            new Request('https://github.com/torvalds/linux.git/info/refs?service=git-upload-pack'),
            new Request('https://github.com/torvalds/linux.git/git-upload-pack', {
              body: 'want-stream-payload',
              method: 'POST',
            }),
          ]

          const statuses = yield* Effect.forEach(allowedRequests, (request) =>
            invokeWebHandler(handler, request).pipe(Effect.map((response) => response.status)),
          )
          const blockedExternalPush = yield* invokeWebHandler(
            handler,
            new Request('https://github.com/torvalds/linux.git/git-receive-pack', { body: 'evil', method: 'POST' }),
          )
          const blockedGithubWrite = yield* invokeWebHandler(
            handler,
            new Request('https://github.com/totto2727-org/auth-proxy/settings', { body: 'x', method: 'POST' }),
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

        const externalRead = yield* invokeWebHandler(
          handler,
          new Request('https://api.github.com/repos/external-org/repo', {
            headers: { authorization: 'token ghp_dummy_gh_cli_token' },
            method: 'GET',
          }),
        )
        const allowedWrite = yield* invokeWebHandler(
          handler,
          new Request('https://api.github.com/repos/totto2727-org/auth-proxy/issues', {
            body: JSON.stringify({ title: 'Test' }),
            method: 'POST',
          }),
        )
        const allowedOrgWrite = yield* invokeWebHandler(
          handler,
          new Request('https://api.github.com/orgs/totto2727-org/repos', {
            body: JSON.stringify({ name: 'new-repo' }),
            method: 'POST',
          }),
        )
        const allowedUpload = yield* invokeWebHandler(
          handler,
          new Request('https://uploads.github.com/repos/totto2727-org/auth-proxy/releases/1/assets', {
            body: 'binary-asset',
            method: 'POST',
          }),
        )
        const blockedExternalWrite = yield* invokeWebHandler(
          handler,
          new Request('https://api.github.com/repos/external-org/repo/issues', {
            body: JSON.stringify({ title: 'Blocked' }),
            method: 'POST',
          }),
        )
        const blockedExternalOrgWrite = yield* invokeWebHandler(
          handler,
          new Request('https://api.github.com/orgs/external-org/repos', {
            body: JSON.stringify({ name: 'Blocked' }),
            method: 'POST',
          }),
        )
        const blockedUserWrite = yield* invokeWebHandler(
          handler,
          new Request('https://api.github.com/user/repos', {
            body: JSON.stringify({ name: 'nope' }),
            method: 'POST',
          }),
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
          const queryBody = JSON.stringify({ query: 'query { viewer { login } }' })
          const mutationByNode = JSON.stringify({
            query: 'mutation($id: ID!) { addComment(input: { subjectId: $id, body: "ok" }) { clientMutationId } }',
            variables: { id: 'R_allowed_node' },
          })
          const mutationExternalNode = JSON.stringify({
            query: 'mutation($id: ID!) { addComment(input: { subjectId: $id, body: "nope" }) { clientMutationId } }',
            variables: { id: 'R_external_node' },
          })
          const mutationUnknown = JSON.stringify({
            query: 'mutation { addComment(input: { subjectId: "unknown", body: "x" }) { clientMutationId } }',
          })

          const readRes = yield* invokeWebHandler(
            handler,
            new Request('https://api.github.com/graphql', { body: queryBody, method: 'POST' }),
          )
          const allowedMutRes = yield* invokeWebHandler(
            handler,
            new Request('https://api.github.com/graphql', { body: mutationByNode, method: 'POST' }),
          )
          const blockedExtRes = yield* invokeWebHandler(
            handler,
            new Request('https://api.github.com/graphql', { body: mutationExternalNode, method: 'POST' }),
          )
          const blockedUnknownRes = yield* invokeWebHandler(
            handler,
            new Request('https://api.github.com/graphql', { body: mutationUnknown, method: 'POST' }),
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

          const githubGet = yield* invokeWebHandler(
            handler,
            new Request('https://github.com/totto2727-org/auth-proxy', {
              headers: { authorization: 'Basic ZHVtbXk6ZHVtbXk=' },
              method: 'GET',
            }),
          )
          const health = yield* invokeWebHandler(handler, new Request('https://auth-proxy-github.internal/_health'))
          const rejectedHosts = [
            new Request('https://fatedb-api.totto2727.dev/api/graphs'),
            new Request('https://projektor-api.totto2727.dev/v1/issues'),
            new Request('https://context7.com/api/v1/search'),
            new Request('https://example.com/anything'),
          ]
          const rejectedStatuses = yield* Effect.forEach(rejectedHosts, (request) =>
            invokeWebHandler(handler, request).pipe(Effect.map((response) => response.status)),
          )
          const forwarded = yield* Ref.get(captured)

          expect([githubGet.status, health.status]).toStrictEqual([httpStatusOk, httpStatusOk])
          expect(rejectedStatuses).toStrictEqual(rejectedHosts.map(() => httpStatusForbidden))
          expect(forwarded[firstIndex]?.authorization).toBe(expectedBasic('ghp_public_readonly_token'))
        }),
      ),
  )
})

const makeBrowserMarkdownRequest = (): Request =>
  new Request('https://browser-api.totto2727.dev/client/v4/accounts/acct-1/browser-rendering/markdown?cacheTTL=60', {
    body: '{"url":"https://example.com"}',
    headers: { authorization: 'Bearer dummy-client-token', 'content-type': 'application/json' },
    method: 'POST',
  })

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
            const response = await Promise.resolve(new Response('unexpected-next', { status: httpStatusForbidden }))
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
            request: new Request('https://browser-api.totto2727.dev/client/v4/user/tokens/verify', { method: 'GET' }),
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

describe('auth-proxy-fatedb worker', () => {
  it.effect(
    'blocks direct fetch, unauthenticated Gateway, and non-FateDB hosts, and passes authenticated WARP traffic to FATEDB without tokens',
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const captured: { authorization: string | undefined; bodyText: string; method: string; url: string }[] = []
          const fatedbEnv = {
            FATEDB: {
              fetch: async (forwarded: Request): Promise<Response> => {
                const bodyText = await forwarded.text()
                captured.push({
                  authorization: forwarded.headers.get('authorization') ?? undefined,
                  bodyText,
                  method: forwarded.method,
                  url: forwarded.url,
                })
                return new Response('fatedb-response', { status: httpStatusOk })
              },
            },
          }
          const runtime = createFateDbProxyRuntime()
          yield* Effect.addFinalizer(() => runPromise(runtime.dispose))

          const health = yield* invokeRuntimeFetch(
            runtime,
            new Request('https://auth-proxy-fatedb.internal/_health'),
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
            request: new Request('https://github.com/totto2727-org/auth-proxy'),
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
