import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { describe, expect, it } from '@effect/vitest'
import { Data, Effect, Option, Ref } from 'effect'

import {
  apiTokenTestEnv,
  expectedBasic,
  invokeWebHandler,
  makeApiTokenTestHandler,
  makeGitHubTestHandler,
  runPromise,
} from '#tests/proxy-harness.ts'

import type { AuthProxyRuntime } from './gateway-middleware.ts'
import { httpStatusForbidden, httpStatusOk } from './http-status.ts'
import { createApiTokenProxyRuntime } from './workers/api-token-runtime.ts'
import { createFateDbProxyRuntime } from './workers/fatedb-runtime.ts'

const firstIndex = 0
const httpsPort = 443
const testSourcePort = 50_000
const zeroCalls = 0
const singleCall = 1

const makeGatewayContext = (
  identityFn: GatewayMiddlewareContext['identity'] = async () => {
    const result = await Promise.resolve({ email: 'agent@totto2727.dev' })
    return result
  },
): GatewayMiddlewareContext => ({
  accountId: 'test-account',
  devicePosture: async () => {
    const result = await Promise.resolve({ checks: { passed: [] } })
    return result
  },
  domainCategories: [],
  dstIp: '1.1.1.1',
  dstPort: httpsPort,
  host: 'fatedb-api.totto2727.dev',
  identity: identityFn,
  networkProtocol: 'tcp',
  policyId: '00000000-0000-0000-0000-000000000000',
  srcIp: '10.0.0.1',
  srcPort: testSourcePort,
  uri: 'https://fatedb-api.totto2727.dev/api/graphs',
})

class TestIdentityLookupError extends Data.TaggedError('TestIdentityLookupError')<{
  message: string
}> {}

interface InvokeGatewayInput {
  context?: GatewayMiddlewareContext | undefined
  next: GatewayMiddlewareNext
  request: Request
  runtime: AuthProxyRuntime
}

const invokeGateway = ({ context, next, request, runtime }: InvokeGatewayInput): Effect.Effect<Response> =>
  runPromise(async () => {
    const response = await runtime.handleGateway(request, context ?? makeGatewayContext(), next)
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

describe('auth-proxy-api-token worker', () => {
  it.effect('injects Worker Secrets for API services and rejects unmatched and other-worker hosts', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { captured, handler } = yield* makeApiTokenTestHandler()
        const cases: [string, string, string][] = [
          [
            'https://api.cloudflare.com/client/v4/accounts/acct-1/browser-rendering/content',
            'POST',
            'Bearer cf-browser-token',
          ],
          ['https://context7.com/api/v1/search', 'GET', 'Bearer ctx7-token'],
          ['https://mcp.context7.com/mcp', 'POST', 'Bearer ctx7-token'],
          ['https://api.monid.ai/v1/monitors', 'GET', 'Bearer monid-token'],
          ['https://projektor-api.totto2727.dev/v1/issues', 'POST', 'Bearer projektor-token'],
        ]

        const statuses = yield* Effect.forEach(cases, ([url, method]) =>
          invokeWebHandler(
            handler,
            new Request(url, {
              headers: { authorization: 'Bearer dummy-client-token' },
              method,
            }),
          ).pipe(Effect.map((response) => response.status)),
        )
        const health = yield* invokeWebHandler(handler, new Request('https://auth-proxy-api-token.internal/_health'))
        const rejectedRequests = [
          new Request('https://api.cloudflare.com/client/v4/zones', { method: 'GET' }),
          new Request('https://api.turso.tech/v1/databases', { method: 'GET' }),
          new Request('https://app-totto2727-ai.turso.io/v2/pipeline', { method: 'POST' }),
          new Request('https://fatedb.totto2727.dev/api/graphs', { method: 'GET' }),
          new Request('https://fatedb-api.totto2727.dev/api/graphs', { method: 'GET' }),
          new Request('https://github.com/totto2727-org/auth-proxy', { method: 'GET' }),
          new Request('https://api.github.com/repos/totto2727-org/auth-proxy', { method: 'GET' }),
        ]
        const rejectedStatuses = yield* Effect.forEach(rejectedRequests, (request) =>
          invokeWebHandler(handler, request).pipe(Effect.map((response) => response.status)),
        )
        const forwarded = yield* Ref.get(captured)

        expect(statuses).toStrictEqual(cases.map(() => httpStatusOk))
        expect(health.status).toBe(httpStatusOk)
        expect(forwarded.map((item) => item.authorization)).toStrictEqual(cases.map((entry) => entry[2]))
        expect(rejectedStatuses).toStrictEqual(rejectedRequests.map(() => httpStatusForbidden))
      }),
    ),
  )

  it.effect('streams request and response bodies transparently through GatewayMiddleware next()', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const capturedNext: { authorization: string | undefined; bodyText: string } = {
          authorization: undefined,
          bodyText: '',
        }
        const chunkPayload = 'streaming-projektor-request'
        const responsePayload = 'streaming-projektor-response'

        const runtime = createApiTokenProxyRuntime(apiTokenTestEnv)
        yield* Effect.addFinalizer(() => runPromise(runtime.dispose))

        const request = new Request('https://projektor-api.totto2727.dev/v1/issues', {
          body: chunkPayload,
          headers: { 'content-type': 'application/json' },
          method: 'POST',
        })

        const response = yield* invokeGateway({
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

describe('auth-proxy-fatedb worker', () => {
  it.effect(
    'blocks direct fetch, unauthenticated Gateway, and non-FateDB hosts, and passes authenticated WARP traffic to FATEDB without tokens',
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const captured: { authorization: string | undefined; bodyText: string; method: string; url: string }[] = []
          const runtime = createFateDbProxyRuntime({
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
          })
          yield* Effect.addFinalizer(() => runPromise(runtime.dispose))

          const health = yield* invokeWebHandler(
            runtime.handleFetch,
            new Request('https://auth-proxy-fatedb.internal/_health'),
          )
          const directFetchRes = yield* invokeWebHandler(runtime.handleFetch, makeFateDbRequest())
          const unauthenticatedGatewayRes = yield* invokeGateway({
            context: makeGatewayContext(async () => {
              const none = await Promise.resolve(Option.getOrNull(Option.none()))
              return none
            }),
            next: unusedGatewayNext,
            request: makeFateDbRequest(),
            runtime,
          })
          const failedIdentityGatewayRes = yield* invokeGateway({
            context: makeGatewayContext(async () => {
              await Promise.resolve()
              throw new TestIdentityLookupError({ message: 'identity lookup failed' })
            }),
            next: unusedGatewayNext,
            request: makeFateDbRequest(),
            runtime,
          })
          const otherHostGatewayRes = yield* invokeGateway({
            context: makeGatewayContext(),
            next: unusedGatewayNext,
            request: new Request('https://github.com/totto2727-org/auth-proxy'),
            runtime,
          })
          const countBeforeAuth = captured.length

          const authenticatedGatewayRes = yield* invokeGateway({
            context: makeGatewayContext(),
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
