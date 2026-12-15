import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { Array, Data, Effect, Match, Option, Predicate, Stream } from 'effect'
import { Headers, HttpClientResponse, HttpServerRequest, HttpServerResponse } from 'effect/http'
import type { HttpBody, HttpClientRequest } from 'effect/http'

import type { FateDbFetcher } from '#src/fatedb-proxy.ts'
import type { AuthProxyRuntime } from '#src/gateway-middleware.ts'
import { httpStatusForbidden } from '#src/http-status.ts'

const httpsPort = 443
const testSourcePort = 50_000

class TestIdentityLookupError extends Data.TaggedError('TestIdentityLookupError')<{
  message: string
}> {}

export interface TestGatewayContextOptions {
  accountId?: string | undefined
  host?: string | undefined
  identity?: 'blank' | 'none' | 'throw' | undefined
  policyId?: string | undefined
  sni?: string | undefined
  uri?: string | undefined
}

export interface GatewayResponseSnapshot {
  status: number
  headers: Headers.Headers
  bodyText: string
}

export interface CapturedGatewayNext {
  url: string
  method: string
  headers: Headers.Headers
  bodyText: string
}

export interface InvokeGatewayOptions<Env> {
  context?: GatewayMiddlewareContext | undefined
  env: Env
  next?: ((forwarded: CapturedGatewayNext) => Effect.Effect<HttpServerResponse.HttpServerResponse>) | undefined
  request: HttpClientRequest.HttpClientRequest
  runtime: AuthProxyRuntime<Env>
}

export const runPromise = <A>(thunk: () => Promise<A>): Effect.Effect<A> =>
  Effect.promise(async () => {
    const result = await thunk()
    return result
  })

export const readHttpBodyText = (body: HttpBody.HttpBody): Effect.Effect<string> =>
  Match.value(body).pipe(
    Match.tag('Empty', () => Effect.succeed('')),
    Match.tag('Uint8Array', ({ body: bytes }) => Effect.succeed(new TextDecoder().decode(bytes))),
    Match.tag('Raw', ({ body: raw }) => Effect.succeed(Predicate.isString(raw) ? raw : '')),
    Match.tag('Stream', ({ stream }) =>
      Stream.runCollect(stream).pipe(
        Effect.map((chunks) => Array.map(chunks, (chunk) => new TextDecoder().decode(chunk)).join('')),
        Effect.orElseSucceed(() => ''),
      ),
    ),
    Match.orElse(() => Effect.succeed('')),
  )

// Private Web boundary adapters: Effect v4 HttpClientResponse only exposes `fromWeb`, and Cloudflare Workers
// `GatewayMiddleware.handle` / `default.fetch` strictly accept/return Web Request/Response.
const toBoundaryWebRequest = (request: HttpClientRequest.HttpClientRequest): Effect.Effect<Request> => {
  const serverRequest = HttpServerRequest.fromClientRequest(request)
  return HttpServerRequest.toWeb(serverRequest.modify({ url: serverRequest.originalUrl })).pipe(Effect.orDie)
}

export const makeMockClientResponse = (
  request: HttpClientRequest.HttpClientRequest,
  response: HttpServerResponse.HttpServerResponse,
): HttpClientResponse.HttpClientResponse => HttpClientResponse.fromWeb(request, HttpServerResponse.toWeb(response))

const buildIdentityEffect = (
  mode: TestGatewayContextOptions['identity'],
): Effect.Effect<Awaited<ReturnType<GatewayMiddlewareContext['identity']>>, TestIdentityLookupError> => {
  if (mode === 'none') {
    return Effect.succeed(Option.getOrNull(Option.none()))
  }
  if (mode === 'blank') {
    return Effect.succeed({ email: '   ' })
  }
  if (mode === 'throw') {
    return Effect.fail(new TestIdentityLookupError({ message: 'identity lookup failed' }))
  }
  return Effect.succeed({ email: 'agent@totto2727.dev' })
}

export const makeTestGatewayContext = (overrides?: TestGatewayContextOptions): GatewayMiddlewareContext => {
  const identityEffect = buildIdentityEffect(overrides?.identity)
  const base: GatewayMiddlewareContext = {
    accountId: overrides?.accountId ?? 'test-account',
    devicePosture: async () =>
      // oxlint-disable-next-line rules/no-effect-runtime-run -- Test boundary bridges Effect value to Cloudflare GatewayMiddlewareContext Promise contract.
      Effect.runPromise(Effect.succeed({ checks: { passed: [] } })),
    domainCategories: [],
    dstIp: '1.1.1.1',
    dstPort: httpsPort,
    host: overrides?.host ?? 'fatedb-api.totto2727.dev',
    identity: async () =>
      // oxlint-disable-next-line rules/no-effect-runtime-run -- Test boundary bridges Effect identity lookup to Cloudflare GatewayMiddlewareContext Promise contract.
      Effect.runPromise(identityEffect),
    networkProtocol: 'tcp',
    policyId: overrides?.policyId ?? '00000000-0000-0000-0000-000000000000',
    srcIp: '10.0.0.1',
    srcPort: testSourcePort,
    uri: overrides?.uri ?? 'https://fatedb-api.totto2727.dev/api/graphs',
  }
  return Predicate.isNotNullish(overrides?.sni) ? { ...base, sni: overrides.sni } : base
}

const resolveFetchInputUrl = (input: RequestInfo | URL): string => {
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

const readFetchInitBody = async (body: BodyInit | null | undefined): Promise<string> => {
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

const readWebResponseSnapshot = async (response: Response): Promise<GatewayResponseSnapshot> => {
  const bodyText = await response.text()
  return {
    bodyText,
    headers: Headers.fromInput(response.headers),
    status: response.status,
  }
}

const makeGatewayNextBridge =
  (
    onNext: ((forwarded: CapturedGatewayNext) => Effect.Effect<HttpServerResponse.HttpServerResponse>) | undefined,
  ): GatewayMiddlewareNext =>
  async (forwarded) => {
    const bodyText = await forwarded.text()
    const snapshot: CapturedGatewayNext = {
      bodyText,
      headers: Headers.fromInput(forwarded.headers),
      method: forwarded.method,
      url: forwarded.url,
    }
    const effectResponse = Predicate.isNotNullish(onNext)
      ? onNext(snapshot)
      : Effect.succeed(HttpServerResponse.text('unexpected-next', { status: httpStatusForbidden }))
    // oxlint-disable-next-line rules/no-effect-runtime-run -- Test boundary bridges Effect next() handler to Cloudflare GatewayMiddlewareNext Promise contract.
    const serverResponse = await Effect.runPromise(effectResponse)
    return HttpServerResponse.toWeb(serverResponse)
  }

export const invokeGateway = <Env>({
  context,
  env,
  next: onNext,
  request,
  runtime,
}: InvokeGatewayOptions<Env>): Effect.Effect<GatewayResponseSnapshot> =>
  Effect.gen(function* () {
    const webRequest = yield* toBoundaryWebRequest(request)
    const gatewayNext = makeGatewayNextBridge(onNext)
    return yield* runPromise(async () => {
      const response = await runtime.handleGateway({
        context: context ?? makeTestGatewayContext(),
        env,
        next: gatewayNext,
        request: webRequest,
      })
      return readWebResponseSnapshot(response)
    })
  })

export const invokeRuntimeFetch = <Env>(
  runtime: AuthProxyRuntime<Env>,
  request: HttpClientRequest.HttpClientRequest,
  env: Env,
): Effect.Effect<GatewayResponseSnapshot> =>
  Effect.gen(function* () {
    const webRequest = yield* toBoundaryWebRequest(request)
    return yield* runPromise(async () => {
      const response = await runtime.handleFetch(webRequest, env)
      return readWebResponseSnapshot(response)
    })
  })

export const makeMockFateDbFetcher = (
  onFetch: (captured: CapturedGatewayNext) => Effect.Effect<HttpServerResponse.HttpServerResponse>,
): FateDbFetcher => ({
  fetch: async (input, init) => {
    const bodyText = await readFetchInitBody(init?.body)
    const effectResponse = onFetch({
      bodyText,
      headers: Headers.fromInput(init?.headers),
      method: init?.method ?? 'GET',
      url: resolveFetchInputUrl(input),
    })
    // oxlint-disable-next-line rules/no-effect-runtime-run -- Test boundary bridges Effect FATEDB mock handler to Cloudflare Service Binding Fetcher Promise contract.
    const serverResponse = await Effect.runPromise(effectResponse)
    return HttpServerResponse.toWeb(serverResponse)
  },
})
