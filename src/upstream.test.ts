import { describe, expect, it } from '@effect/vitest'
import { Array, Effect, Layer, Match, Predicate, Ref, Stream } from 'effect'
import type { Scope } from 'effect'
import { SecureRandom, Signature } from 'effect/crypto'
import { HttpClient, HttpClientResponse, HttpEffect, HttpRouter, HttpServerRequest } from 'effect/http'
import type { HttpClientRequest } from 'effect/http'

import {
  appInstallationToken,
  GatewayAuthAllow,
  githubTestEnv,
  invokeWebHandler,
  makeGitHubTestHandler,
  makeTestGatewayContext,
  runPromise,
} from '#tests/proxy-harness.ts'
import type { WebRequestHandler } from '#tests/proxy-harness.ts'

import { GitHubAppTokenProviderStatic } from './github-app.ts'
import { makeGitHubCredentialsLayer } from './github-credentials.ts'
import { httpStatusForbidden, httpStatusOk } from './http-status.ts'
import { AuthProxyPolicyLive } from './policy.ts'
import { authProxyRouterConfig } from './router.ts'
import { makeGatewayNextUpstreamTransport, UpstreamTransport, UpstreamTransportFromHttpClient } from './upstream.ts'
import {
  createGitHubProxyRuntime,
  dispatchGitHubProxyRequest,
  GitHubProxyRouterLive,
} from './workers/github-runtime.ts'

const queryJson = JSON.stringify({ query: 'query { viewer { login } }' })

const encodeWithUtf8Bom = (text: string): Uint8Array<ArrayBuffer> => new TextEncoder().encode(`\uFEFF${text}`)

const readRequestText = (request: Request | undefined): Effect.Effect<string> =>
  runPromise(async () => {
    if (Predicate.isNullish(request)) {
      return ''
    }
    const text = await request.text()
    return text
  })

const decodeClientBody = (request: HttpClientRequest.HttpClientRequest | undefined): string =>
  Predicate.isNullish(request)
    ? ''
    : Match.value(request.body).pipe(
        Match.tag('Uint8Array', ({ body }) => new TextDecoder().decode(body)),
        Match.orElse(() => ''),
      )

const readStreamClientBody = (
  request: HttpClientRequest.HttpClientRequest | undefined,
): Effect.Effect<{ isStream: boolean; text: string }> =>
  Predicate.isNullish(request)
    ? Effect.succeed({ isStream: false, text: '' })
    : Match.value(request.body).pipe(
        Match.tag('Stream', ({ stream }) =>
          Stream.runCollect(stream).pipe(
            Effect.map((chunks) => ({
              isStream: true,
              text: Array.map(chunks, (chunk) => new TextDecoder().decode(chunk)).join(''),
            })),
            Effect.orElseSucceed(() => ({ isStream: true, text: '' })),
          ),
        ),
        Match.orElse(() => Effect.succeed({ isStream: false, text: '' })),
      )

const makeCapturingHttpClient = (captured: Ref.Ref<HttpClientRequest.HttpClientRequest[]>): HttpClient.HttpClient =>
  HttpClient.make((request) => {
    const okResponse = new Response('upstream-ok', { status: httpStatusOk })
    const clientResponse = HttpClientResponse.fromWeb(request, okResponse)
    return Ref.update(captured, (items) => [...items, request]).pipe(Effect.as(clientResponse))
  })

const makeHttpClientGitHubHandler = (
  captured: Ref.Ref<HttpClientRequest.HttpClientRequest[]>,
): Effect.Effect<WebRequestHandler, never, Scope.Scope> =>
  Effect.gen(function* () {
    const clientLayer = Layer.succeed(HttpClient.HttpClient, makeCapturingHttpClient(captured))
    const transportLayer = UpstreamTransportFromHttpClient.pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Unit test provides capturing HttpClient.
      Layer.provide(clientLayer),
    )
    const testLayer = GitHubProxyRouterLive.pipe(
      // oxlint-disable-next-line rules/no-effect-provide -- Unit test provides GatewayAuthAllow.
      Layer.provideMerge(GatewayAuthAllow),
      // oxlint-disable-next-line rules/no-effect-provide -- Unit test provides static GitHub App token provider.
      Layer.provideMerge(GitHubAppTokenProviderStatic(appInstallationToken)),
      // oxlint-disable-next-line rules/no-effect-provide -- Unit test provides capturing HttpClient.
      Layer.provideMerge(clientLayer),
      // oxlint-disable-next-line rules/no-effect-provide -- Unit test provides WebCrypto Signature.
      Layer.provideMerge(Signature.layerWebCrypto),
      // oxlint-disable-next-line rules/no-effect-provide -- Unit test provides WebCrypto SecureRandom.
      Layer.provideMerge(SecureRandom.layerWebCrypto),
      // oxlint-disable-next-line rules/no-effect-provide -- Unit test provides UpstreamTransportFromHttpClient.
      Layer.provideMerge(transportLayer),
      // oxlint-disable-next-line rules/no-effect-provide -- Unit test provides AuthProxyPolicyLive.
      Layer.provideMerge(AuthProxyPolicyLive),
      // oxlint-disable-next-line rules/no-effect-provide -- Unit test provides strict HttpRouter.RouterConfig.
      Layer.provideMerge(Layer.succeed(HttpRouter.RouterConfig, authProxyRouterConfig)),
      // oxlint-disable-next-line rules/no-effect-provide -- Unit test provides GitHubCredentials.
      Layer.provideMerge(makeGitHubCredentialsLayer(githubTestEnv)),
    )
    const { dispose, handler } = HttpEffect.toWebHandlerLayer(dispatchGitHubProxyRequest, testLayer)
    yield* Effect.addFinalizer(() => runPromise(dispose))
    return handler
  })

const makeBomGraphQLRequest = (contentType?: string): Request => {
  const bomBytes = encodeWithUtf8Bom(queryJson)
  const headers: Record<string, string> = Predicate.isNullish(contentType)
    ? { 'content-length': String(bomBytes.byteLength) }
    : { 'content-length': String(bomBytes.byteLength), 'content-type': contentType }
  return new Request('https://api.github.com/graphql', { body: bomBytes, headers, method: 'POST' })
}

const forwardThroughGatewayTransport = (
  originalRequest: Request,
): Effect.Effect<{ bodyUsedBeforeForward: boolean; forwardedBody: string }> =>
  Effect.gen(function* () {
    const captured: Request[] = []
    const transport = makeGatewayNextUpstreamTransport(async (forwarded) => {
      captured.push(forwarded)
      const response = await Promise.resolve(new Response('ok', { status: httpStatusOk }))
      return response
    }, originalRequest)
    const bodyUsedBeforeForward = originalRequest.bodyUsed
    const serverRequest = HttpServerRequest.fromWeb(originalRequest)
    yield* transport
      .forward({
        headers: serverRequest.headers,
        request: serverRequest,
        targetUrl: new URL(originalRequest.url),
      })
      .pipe(Effect.orDie)
    const [forwarded] = captured
    const forwardedBody = yield* readRequestText(forwarded)
    return { bodyUsedBeforeForward, forwardedBody }
  })

describe('graphql request.text forwarding via gateway next()', () => {
  it.effect('strips stale content-length and preserves application/json for UTF-8 BOM payloads', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const runtime = createGitHubProxyRuntime()
        yield* Effect.addFinalizer(() => runPromise(runtime.dispose))

        const forwardedRequests: Request[] = []
        const next = async (request: Request): Promise<Response> => {
          forwardedRequests.push(request)
          const response = await Promise.resolve(new Response('gateway-ok', { status: httpStatusOk }))
          return response
        }
        const context = makeTestGatewayContext(undefined, {
          host: 'api.github.com',
          sni: 'api.github.com',
          uri: 'https://api.github.com/graphql',
        })

        const resWith = yield* runPromise(async () => {
          const response = await runtime.handleGateway({
            context,
            env: githubTestEnv,
            next,
            request: makeBomGraphQLRequest('application/json'),
          })
          return response
        })
        const resWithout = yield* runPromise(async () => {
          const response = await runtime.handleGateway({
            context,
            env: githubTestEnv,
            next,
            request: makeBomGraphQLRequest(),
          })
          return response
        })
        const [firstForwarded, secondForwarded] = forwardedRequests
        const firstBody = yield* readRequestText(firstForwarded)
        const secondBody = yield* readRequestText(secondForwarded)

        expect([resWith.status, resWithout.status]).toStrictEqual([httpStatusOk, httpStatusOk])
        expect([firstBody, secondBody]).toStrictEqual([queryJson, queryJson])
        expect([
          firstForwarded?.headers.has('content-length'),
          secondForwarded?.headers.has('content-length'),
        ]).toStrictEqual([false, false])
        expect([
          firstForwarded?.headers.get('content-type'),
          secondForwarded?.headers.get('content-type'),
        ]).toStrictEqual(['application/json', 'application/json'])
      }),
    ),
  )
})

describe('graphql request.text forwarding via HttpClient', () => {
  it.effect('recalculates content-length and preserves application/json for UTF-8 BOM payloads', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const captured = yield* Ref.make<HttpClientRequest.HttpClientRequest[]>([])
        const handler = yield* makeHttpClientGitHubHandler(captured)
        const expectedUtf8Length = String(new TextEncoder().encode(queryJson).byteLength)

        const resWith = yield* invokeWebHandler(handler, makeBomGraphQLRequest('application/json'))
        const resWithout = yield* invokeWebHandler(handler, makeBomGraphQLRequest())
        const [firstReq, secondReq] = yield* Ref.get(captured)

        expect([resWith.status, resWithout.status]).toStrictEqual([httpStatusOk, httpStatusOk])
        expect([decodeClientBody(firstReq), decodeClientBody(secondReq)]).toStrictEqual([queryJson, queryJson])
        expect([firstReq?.headers['content-type'], secondReq?.headers['content-type']]).toStrictEqual([
          'application/json',
          'application/json',
        ])
        expect([firstReq?.headers['content-length'], secondReq?.headers['content-length']]).toStrictEqual([
          expectedUtf8Length,
          expectedUtf8Length,
        ])
      }),
    ),
  )
})

describe('non-graphql streaming and graphql fail-closed invariants', () => {
  it.effect('forwards non-GraphQL POST bodies via Gateway next() without consuming originalRequest.body', () =>
    Effect.gen(function* () {
      const restPayload = JSON.stringify({ title: 'Streamed issue' })
      const gitPackPayload = '001e# service=git-receive-pack\n0000'
      const restResult = yield* forwardThroughGatewayTransport(
        new Request('https://api.github.com/repos/totto2727-org/auth-proxy/issues', {
          body: restPayload,
          headers: { 'content-type': 'application/json' },
          method: 'POST',
        }),
      )
      const gitResult = yield* forwardThroughGatewayTransport(
        new Request('https://github.com/totto2727-org/auth-proxy/git-receive-pack', {
          body: gitPackPayload,
          headers: { 'content-type': 'application/x-git-receive-pack-request' },
          method: 'POST',
        }),
      )

      expect(restResult).toStrictEqual({ bodyUsedBeforeForward: false, forwardedBody: restPayload })
      expect(gitResult).toStrictEqual({ bodyUsedBeforeForward: false, forwardedBody: gitPackPayload })
    }),
  )

  it.effect('forwards non-GraphQL POST bodies via HttpClient as an unconsumed stream', () =>
    Effect.gen(function* () {
      const restPayload = JSON.stringify({ title: 'Streamed issue' })
      const captured = yield* Ref.make<HttpClientRequest.HttpClientRequest[]>([])
      const clientLayer = Layer.succeed(HttpClient.HttpClient, makeCapturingHttpClient(captured))
      const transportLayer = UpstreamTransportFromHttpClient.pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Unit test provides capturing HttpClient.
        Layer.provide(clientLayer),
      )
      const webRequest = new Request('https://api.github.com/repos/totto2727-org/auth-proxy/issues', {
        body: restPayload,
        headers: { 'content-type': 'application/json' },
        method: 'POST',
      })
      const serverRequest = HttpServerRequest.fromWeb(webRequest)
      // oxlint-disable-next-line rules/no-effect-provide -- Unit test provides UpstreamTransportFromHttpClient.
      const transport = yield* Effect.provide(UpstreamTransport, transportLayer)
      yield* transport.forward({
        headers: serverRequest.headers,
        request: serverRequest,
        targetUrl: new URL(webRequest.url),
      })

      const [capturedReq] = yield* Ref.get(captured)
      const bodyUsedBeforeStreamRead = webRequest.bodyUsed
      const streamResult = yield* readStreamClientBody(capturedReq)

      expect(bodyUsedBeforeStreamRead).toBe(false)
      expect(streamResult).toStrictEqual({ isStream: true, text: restPayload })
    }),
  )

  it.effect('returns 403 Forbidden for invalid JSON and empty POST /graphql bodies', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { captured, handler } = yield* makeGitHubTestHandler()
        const invalidJsonRes = yield* invokeWebHandler(
          handler,
          new Request('https://api.github.com/graphql', {
            body: '{broken-json',
            headers: { 'content-type': 'application/json' },
            method: 'POST',
          }),
        )
        const emptyBodyRes = yield* invokeWebHandler(
          handler,
          new Request('https://api.github.com/graphql', {
            body: '',
            headers: { 'content-type': 'application/json' },
            method: 'POST',
          }),
        )
        const noBodyRes = yield* invokeWebHandler(
          handler,
          new Request('https://api.github.com/graphql', { method: 'POST' }),
        )
        const forwarded = yield* Ref.get(captured)

        expect([invalidJsonRes.status, emptyBodyRes.status, noBodyRes.status]).toStrictEqual([
          httpStatusForbidden,
          httpStatusForbidden,
          httpStatusForbidden,
        ])
        expect(forwarded).toStrictEqual([])
      }),
    ),
  )
})
