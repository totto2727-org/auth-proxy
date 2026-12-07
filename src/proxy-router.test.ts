import type { GatewayMiddlewareContext } from '@cloudflare/zt-types'
import { describe, expect, it } from '@effect/vitest'
import { Effect, Layer, Option, Ref } from 'effect'
import { Base64 } from 'effect/encoding'
import { HttpClient, HttpClientResponse, HttpEffect, HttpRouter, HttpServerResponse } from 'effect/http'

import { handleGatewayRequest } from './gateway-middleware.ts'
import { GitHubAppTokenProviderStatic } from './github-app.ts'
import { httpStatusForbidden, httpStatusOk } from './http-status.ts'
import { AuthProxyRoutes, ProxyRegistryLive } from './router.ts'
import type { AuthProxyRuntimeConfig } from './router.ts'
import { SecretStoreFromRawEnv } from './secrets.ts'
import { TursoDbTokenProviderStatic } from './turso-token.ts'
import { UpstreamTransport } from './upstream.ts'

const emptyBufferLength = 0
const firstIndex = 0
const secondIndex = 1
const httpsPort = 443
const testSourcePort = 50_000

const makeSecretsStoreBinding = (secretValue: string): { get: () => Promise<string> } => ({
  get: async () => {
    const resolved = await Promise.resolve(secretValue)
    return resolved
  },
})

const testEnv: Record<string, unknown> = {
  AGENT_MARKER_TOKEN: makeSecretsStoreBinding('marker-secret-value'),
  CLOUDFLARE_BROWSER_RUN_TOKEN: makeSecretsStoreBinding('cf-browser-token'),
  CONTEXT7_API_KEY: makeSecretsStoreBinding('ctx7-token'),
  GITHUB_READ_ALL_TOKEN: makeSecretsStoreBinding('ghp_read_all_token'),
  MONID_API_KEY: makeSecretsStoreBinding('monid-token'),
  PROJEKTOR_API_TOKEN: makeSecretsStoreBinding('projektor-token'),
  TURSO_API_TOKEN: makeSecretsStoreBinding('turso-api-token'),
}

interface CapturedForward {
  url: string
  method: string
  authorization: string | undefined
  markerHeader: string | undefined
  bodyText: string
}

type WebRequestHandler = (request: Request) => Promise<Response>

const invokeWebHandler = (handler: WebRequestHandler, request: Request): Effect.Effect<Response> =>
  Effect.promise(async () => {
    const response = await handler(request)
    return response
  })

const makeTestHandler = (
  config?: AuthProxyRuntimeConfig,
): Effect.Effect<{ captured: Ref.Ref<CapturedForward[]>; handler: WebRequestHandler }> =>
  Effect.gen(function* () {
    const captured = yield* Ref.make<CapturedForward[]>([])
    const secretStoreLayer = SecretStoreFromRawEnv(testEnv)
    const githubAppLayer = GitHubAppTokenProviderStatic('ghs_app_installation_token')
    const tursoTokenLayer = TursoDbTokenProviderStatic('turso_short_lived_jwt')
    const tokenProviders = Layer.mergeAll(githubAppLayer, tursoTokenLayer)
    const registryLayer = ProxyRegistryLive(config).pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness injects static token providers into ProxyRegistry.
      Layer.provide(tokenProviders),
    )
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
            markerHeader: headers['x-auth-proxy-marker'],
            method: request.method,
            url: targetUrl.toString(),
          }
          yield* Ref.update(captured, (items) => [...items, entry])
          return HttpServerResponse.text('upstream-ok', { status: httpStatusOk })
        }),
    })
    const routes = AuthProxyRoutes.pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Test harness binds test SecretStore, ProxyRegistry, and mock UpstreamTransport.
      HttpRouter.provideRequest(Layer.mergeAll(secretStoreLayer, registryLayer, transportLayer)),
    )
    const handler = HttpEffect.toWebHandler(
      Effect.gen(function* () {
        const http = yield* HttpRouter.toHttpEffect(routes)
        return yield* http
      }),
    )
    return { captured, handler }
  })

const expectedBasic = (token: string): string => `Basic ${Base64.encode(`x-access-token:${token}`)}`

const dummyGatewayContext: GatewayMiddlewareContext = {
  accountId: 'test-account',
  devicePosture: async () => {
    const result = await Promise.resolve({ checks: { passed: [] } })
    return result
  },
  domainCategories: [],
  dstIp: '1.1.1.1',
  dstPort: httpsPort,
  host: 'db-totto2727.turso.io',
  identity: async () => {
    const result = await Promise.resolve({ email: 'agent@totto2727.dev' })
    return result
  },
  networkProtocol: 'tcp',
  policyId: '00000000-0000-0000-0000-000000000000',
  srcIp: '10.0.0.1',
  srcPort: testSourcePort,
  uri: 'https://db-totto2727.turso.io/v2/pipeline',
}

describe('api token and turso proxies', () => {
  it.effect('injects Secrets Store tokens for API services and dynamic JWT for Turso HTTPS', () =>
    Effect.gen(function* () {
      const { captured, handler } = yield* makeTestHandler()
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
        ['https://api.turso.tech/v1/databases', 'GET', 'Bearer turso-api-token'],
        ['https://app-totto2727-ai.turso.io/v2/pipeline', 'POST', 'Bearer turso_short_lived_jwt'],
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
      const nonBrowserCf = yield* invokeWebHandler(
        handler,
        new Request('https://api.cloudflare.com/client/v4/zones', { method: 'GET' }),
      )
      const forwarded = yield* Ref.get(captured)

      expect(statuses).toStrictEqual(cases.map(() => httpStatusOk))
      expect(forwarded.map((item) => item.authorization)).toStrictEqual(cases.map((entry) => entry[2]))
      expect(nonBrowserCf.status).toBe(httpStatusForbidden)
    }),
  )
})

describe('github git and rest proxy', () => {
  it.effect('separates GitHub git-receive-pack (App) and git-upload-pack (READ ALL), blocking external push', () =>
    Effect.gen(function* () {
      const { captured, handler } = yield* makeTestHandler()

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
      const forwarded = yield* Ref.get(captured)

      expect(statuses).toStrictEqual([httpStatusOk, httpStatusOk, httpStatusOk, httpStatusOk])
      expect(blockedExternalPush.status).toBe(httpStatusForbidden)
      expect(forwarded.map((item) => item.authorization)).toStrictEqual([
        expectedBasic('ghs_app_installation_token'),
        expectedBasic('ghs_app_installation_token'),
        expectedBasic('ghp_read_all_token'),
        expectedBasic('ghp_read_all_token'),
      ])
      expect(forwarded.map((item) => item.bodyText)).toStrictEqual([
        '',
        'pack-stream-payload',
        '',
        'want-stream-payload',
      ])
    }),
  )
})

describe('github rest proxy', () => {
  it.effect('enforces GitHub REST write isolation and blocks external writes', () =>
    Effect.gen(function* () {
      const { captured, handler } = yield* makeTestHandler()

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
      const blockedUserWrite = yield* invokeWebHandler(
        handler,
        new Request('https://api.github.com/user/repos', {
          body: JSON.stringify({ name: 'nope' }),
          method: 'POST',
        }),
      )
      const forwarded = yield* Ref.get(captured)

      expect([externalRead.status, allowedWrite.status, allowedUpload.status]).toStrictEqual([
        httpStatusOk,
        httpStatusOk,
        httpStatusOk,
      ])
      expect([blockedExternalWrite.status, blockedUserWrite.status]).toStrictEqual([
        httpStatusForbidden,
        httpStatusForbidden,
      ])
      expect(forwarded.map((item) => item.authorization)).toStrictEqual([
        'Bearer ghp_read_all_token',
        'Bearer ghs_app_installation_token',
        'Bearer ghs_app_installation_token',
      ])
    }),
  )
})

const resolveTestNodeOwner = (nodeId: string): Option.Option<string> => {
  if (nodeId === 'R_allowed_node') {
    return Option.some('totto2727-org')
  }
  if (nodeId === 'R_external_node') {
    return Option.some('external-org')
  }
  return Option.none()
}

describe('github graphql routing', () => {
  it.effect('routes pure read queries to READ ALL, resolves mutation node owners, and blocks external mutations', () =>
    Effect.gen(function* () {
      const { captured, handler } = yield* makeTestHandler({
        resolveGraphQLNodeOwner: (nodeId) => Effect.succeed(resolveTestNodeOwner(nodeId)),
      })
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
      expect([blockedExtRes.status, blockedUnknownRes.status]).toStrictEqual([httpStatusForbidden, httpStatusForbidden])
      expect(forwarded.map((item) => item.authorization)).toStrictEqual([
        'Bearer ghp_read_all_token',
        'Bearer ghs_app_installation_token',
      ])
    }),
  )
})

describe('gateway middleware and coexistence', () => {
  it.effect('supports human browser coexistence, health checks, and fail-closed unmatched hosts', () =>
    Effect.gen(function* () {
      const { captured, handler } = yield* makeTestHandler({ requireMarkerForBrowserTraffic: true })

      const browserResponse = yield* invokeWebHandler(
        handler,
        new Request('https://github.com/totto2727-org/auth-proxy', {
          headers: { 'user-agent': 'Mozilla/5.0' },
          method: 'GET',
        }),
      )
      const agentResponse = yield* invokeWebHandler(
        handler,
        new Request('https://github.com/totto2727-org/auth-proxy', {
          headers: { 'user-agent': 'Mozilla/5.0', 'x-auth-proxy-marker': 'marker-secret-value' },
          method: 'GET',
        }),
      )
      const health = yield* invokeWebHandler(handler, new Request('https://auth-proxy.workers.dev/_health'))
      const unmatched = yield* invokeWebHandler(handler, new Request('https://example.com/anything'))
      const forwarded = yield* Ref.get(captured)

      expect([browserResponse.status, agentResponse.status, health.status, unmatched.status]).toStrictEqual([
        httpStatusOk,
        httpStatusOk,
        httpStatusOk,
        httpStatusForbidden,
      ])
      expect(forwarded[firstIndex]?.authorization).toBeUndefined()
      expect(forwarded[secondIndex]?.authorization).toBe(expectedBasic('ghp_read_all_token'))
      expect(forwarded[secondIndex]?.markerHeader).toBeUndefined()
    }),
  )

  it.effect('streams request and response bodies transparently through GatewayMiddleware next()', () =>
    Effect.gen(function* () {
      const capturedNext: { authorization: string | undefined; bodyText: string } = {
        authorization: undefined,
        bodyText: '',
      }
      const chunkPayload = 'streaming-turso-pipeline-request'
      const responsePayload = 'streaming-turso-pipeline-response'

      const mockHttpClient = HttpClient.make((request) => {
        const tokenResponse = Response.json({ jwt: 'dynamic-turso-jwt' }, { status: httpStatusOk })
        return Effect.succeed(HttpClientResponse.fromWeb(request, tokenResponse))
      })

      const request = new Request('https://db-totto2727.turso.io/v2/pipeline', {
        body: chunkPayload,
        headers: { 'content-type': 'application/json' },
        method: 'POST',
      })

      const response = yield* Effect.promise(async () => {
        const res = await handleGatewayRequest({
          context: dummyGatewayContext,
          env: testEnv,
          httpClientLayer: Layer.succeed(HttpClient.HttpClient, mockHttpClient),
          next: async (forwardedRequest) => {
            capturedNext.authorization = forwardedRequest.headers.get('authorization') ?? undefined
            capturedNext.bodyText = await forwardedRequest.text()
            return new Response(responsePayload, {
              headers: { 'content-type': 'application/json' },
              status: httpStatusOk,
            })
          },
          request,
        })
        return res
      })
      const responseText = yield* Effect.promise(async () => {
        const text = await response.text()
        return text
      })

      expect(response.status).toBe(httpStatusOk)
      expect(responseText).toBe(responsePayload)
      expect(capturedNext.authorization).toBe('Bearer dynamic-turso-jwt')
      expect(capturedNext.bodyText).toBe(chunkPayload)
    }),
  )
})
