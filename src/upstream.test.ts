import { describe, expect, it } from '@effect/vitest'
import { Array, Effect, Layer, Match, Predicate, Ref, Stream } from 'effect'
import type { Scope } from 'effect'
import { SecureRandom, Signature } from 'effect/crypto'
import { HttpBody, HttpClient, HttpClientRequest, HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http'

import {
  appInstallationToken,
  GatewayAuthAllow,
  githubTestEnv,
  invokeGateway,
  invokeProxyHandler,
  makeGitHubTestHandler,
  makeMockClientResponse,
  makeTestGatewayContext,
  runPromise,
} from '#tests/proxy-harness.ts'
import type { CapturedGatewayNext, ProxyTestHandler } from '#tests/proxy-harness.ts'

import { GitHubAppTokenProviderStatic } from './github-app.ts'
import { makeGitHubCredentialsLayer } from './github-credentials.ts'
import { httpStatusForbidden, httpStatusOk } from './http-status.ts'
import { AuthProxyPolicyLive } from './policy.ts'
import { authProxyRouterConfig } from './router.ts'
import { UpstreamTransport, UpstreamTransportFromHttpClient } from './upstream.ts'
import {
  createGitHubProxyRuntime,
  dispatchGitHubProxyRequest,
  GitHubProxyRouterLive,
} from './workers/github-runtime.ts'

const queryJson = JSON.stringify({ query: 'query { viewer { login } }' })

const encodeWithUtf8Bom = (text: string): Uint8Array<ArrayBuffer> => new TextEncoder().encode(`\uFEFF${text}`)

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
    const clientResponse = makeMockClientResponse(
      request,
      HttpServerResponse.text('upstream-ok', { status: httpStatusOk }),
    )
    return Ref.update(captured, (items) => [...items, request]).pipe(Effect.as(clientResponse))
  })

const makeHttpClientGitHubHandler = (
  captured: Ref.Ref<HttpClientRequest.HttpClientRequest[]>,
): Effect.Effect<ProxyTestHandler, never, Scope.Scope> =>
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
    const services = yield* Layer.build(testLayer)
    return (clientRequest) => {
      const serverRequest = HttpServerRequest.fromClientRequest(clientRequest)
      return Effect.scoped(
        dispatchGitHubProxyRequest.pipe(
          // oxlint-disable-next-line rules/no-effect-provide -- Unit test provides built GitHub test layer.
          Effect.provide(services),
          // oxlint-disable-next-line rules/no-effect-provide -- Unit test provides Effect HttpServerRequest.
          Effect.provideService(HttpServerRequest.HttpServerRequest, serverRequest),
        ),
      )
    }
  })

const makeBomGraphQLClientRequest = (contentType?: string): HttpClientRequest.HttpClientRequest => {
  const bomBytes = encodeWithUtf8Bom(queryJson)
  const base = HttpClientRequest.post('https://api.github.com/graphql').pipe(
    HttpClientRequest.setBody(HttpBody.raw(bomBytes, { contentLength: bomBytes.byteLength, contentType })),
  )
  return Predicate.isNullish(contentType)
    ? HttpClientRequest.setHeader(base, 'content-length', String(bomBytes.byteLength))
    : HttpClientRequest.setHeaders(base, {
        'content-length': String(bomBytes.byteLength),
        'content-type': contentType,
      })
}

describe('graphql request.text forwarding via gateway next()', () => {
  it.effect('strips stale content-length and preserves application/json for UTF-8 BOM payloads', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const runtime = createGitHubProxyRuntime()
        yield* Effect.addFinalizer(() => runPromise(runtime.dispose))

        const forwardedRequests: CapturedGatewayNext[] = []
        const captureNext = (forwarded: CapturedGatewayNext): Effect.Effect<HttpServerResponse.HttpServerResponse> =>
          Effect.sync(() => {
            forwardedRequests.push(forwarded)
            return HttpServerResponse.text('gateway-ok', { status: httpStatusOk })
          })
        const context = makeTestGatewayContext({
          host: 'api.github.com',
          sni: 'api.github.com',
          uri: 'https://api.github.com/graphql',
        })

        const resWith = yield* invokeGateway({
          context,
          env: githubTestEnv,
          next: captureNext,
          request: makeBomGraphQLClientRequest('application/json'),
          runtime,
        })
        const resWithout = yield* invokeGateway({
          context,
          env: githubTestEnv,
          next: captureNext,
          request: makeBomGraphQLClientRequest(),
          runtime,
        })
        const [firstForwarded, secondForwarded] = forwardedRequests

        expect([resWith.status, resWithout.status]).toStrictEqual([httpStatusOk, httpStatusOk])
        expect([firstForwarded?.bodyText, secondForwarded?.bodyText]).toStrictEqual([queryJson, queryJson])
        expect([firstForwarded?.headers['content-length'], secondForwarded?.headers['content-length']]).toStrictEqual([
          undefined,
          undefined,
        ])
        expect([firstForwarded?.headers['content-type'], secondForwarded?.headers['content-type']]).toStrictEqual([
          'application/json',
          'application/json',
        ])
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

        const resWith = yield* invokeProxyHandler(handler, makeBomGraphQLClientRequest('application/json'))
        const resWithout = yield* invokeProxyHandler(handler, makeBomGraphQLClientRequest())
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
  it.effect('forwards non-GraphQL POST bodies via HttpClient as an unconsumed stream', () =>
    Effect.gen(function* () {
      const restPayload = JSON.stringify({ title: 'Streamed issue' })
      const gitPackPayload = '001e# service=git-receive-pack\n0000'
      const captured = yield* Ref.make<HttpClientRequest.HttpClientRequest[]>([])
      const clientLayer = Layer.succeed(HttpClient.HttpClient, makeCapturingHttpClient(captured))
      const transportLayer = UpstreamTransportFromHttpClient.pipe(
        // oxlint-disable-next-line rules/no-effect-provide -- Unit test provides capturing HttpClient.
        Layer.provide(clientLayer),
      )
      // oxlint-disable-next-line rules/no-effect-provide -- Unit test provides UpstreamTransportFromHttpClient.
      const transport = yield* Effect.provide(UpstreamTransport, transportLayer)

      const restReq = HttpServerRequest.fromClientRequest(
        HttpClientRequest.post('https://api.github.com/repos/totto2727-org/auth-proxy/issues').pipe(
          HttpClientRequest.bodyText(restPayload, 'application/json'),
        ),
      )
      const gitReq = HttpServerRequest.fromClientRequest(
        HttpClientRequest.post('https://github.com/totto2727-org/auth-proxy/git-receive-pack').pipe(
          HttpClientRequest.bodyText(gitPackPayload, 'application/x-git-receive-pack-request'),
        ),
      )
      yield* transport.forward({
        headers: restReq.headers,
        request: restReq,
        targetUrl: new URL('https://api.github.com/repos/totto2727-org/auth-proxy/issues'),
      })
      yield* transport.forward({
        headers: gitReq.headers,
        request: gitReq,
        targetUrl: new URL('https://github.com/totto2727-org/auth-proxy/git-receive-pack'),
      })

      const [capturedRest, capturedGit] = yield* Ref.get(captured)
      const restStream = yield* readStreamClientBody(capturedRest)
      const gitStream = yield* readStreamClientBody(capturedGit)

      expect(restStream).toStrictEqual({ isStream: true, text: restPayload })
      expect(gitStream).toStrictEqual({ isStream: true, text: gitPackPayload })
    }),
  )

  it.effect('returns 403 Forbidden for invalid JSON and empty POST /graphql bodies', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { captured, handler } = yield* makeGitHubTestHandler()
        const invalidJsonRes = yield* invokeProxyHandler(
          handler,
          HttpClientRequest.post('https://api.github.com/graphql').pipe(
            HttpClientRequest.bodyText('{broken-json', 'application/json'),
          ),
        )
        const emptyBodyRes = yield* invokeProxyHandler(
          handler,
          HttpClientRequest.post('https://api.github.com/graphql').pipe(
            HttpClientRequest.bodyText('', 'application/json'),
          ),
        )
        const noBodyRes = yield* invokeProxyHandler(handler, HttpClientRequest.post('https://api.github.com/graphql'))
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
