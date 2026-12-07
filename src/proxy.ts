import { Array, Context, Data, Effect, Layer, Match, String } from 'effect'
import type { Config, Option } from 'effect'
import { Headers, HttpServerResponse } from 'effect/http'
import type { HttpServerRequest } from 'effect/http'

import {
  httpStatusBadGateway,
  httpStatusForbidden,
  httpStatusInternalServerError,
  httpStatusServiceUnavailable,
} from './http-status.ts'
import { UpstreamTransport } from './upstream.ts'
import type { UpstreamError } from './upstream.ts'

const wildcardPrefixLength = 1

export type DomainProxyError = Data.TaggedEnum<{
  ProxyForbidden: {
    reason: string
  }
  ProxyConfigInvalid: {
    reason: string
  }
  GitHubAppAuthFailure: {
    message: string
    cause: unknown
  }
  TursoAuthFailure: {
    message: string
    cause: unknown
  }
}>

export const makeDomainProxyError = Data.taggedEnum<DomainProxyError>()

export type ProxyError = DomainProxyError | Config.ConfigError | UpstreamError

export type ProxyDecision = Data.TaggedEnum<{
  Forward: {
    headers: Headers.Headers
    bodyOverride?: Uint8Array | undefined
  }
  Reject: {
    status: number
    message: string
  }
}>

export const makeProxyDecision = Data.taggedEnum<ProxyDecision>()

export interface ProxyRequestContext {
  request: HttpServerRequest.HttpServerRequest
  targetUrl: URL
}

export interface ProxyHandler {
  name: string
  matches: (context: ProxyRequestContext) => boolean
  authorize: (context: ProxyRequestContext) => Effect.Effect<ProxyDecision, ProxyError>
}

export interface ProxyRegistryShape {
  proxies: ProxyHandler[]
  match: (context: ProxyRequestContext) => Option.Option<ProxyHandler>
}

export class ProxyRegistry extends Context.Service<ProxyRegistry, ProxyRegistryShape>()('auth-proxy/ProxyRegistry') {}

export const makeProxyRegistry = (proxies: ProxyHandler[]): Layer.Layer<ProxyRegistry> =>
  Layer.succeed(ProxyRegistry, {
    match: (context) => Array.findFirst(proxies, (proxy) => proxy.matches(context)),
    proxies,
  })

export const matchesHostPattern = (hostname: string, pattern: string): boolean => {
  const normalizedHost = String.toLowerCase(hostname)
  const normalizedPattern = String.toLowerCase(pattern)
  if (String.startsWith('*.')(normalizedPattern)) {
    const suffix = String.slice(wildcardPrefixLength)(normalizedPattern)
    return String.endsWith(suffix)(normalizedHost) && normalizedHost.length > suffix.length
  }
  return normalizedHost === normalizedPattern
}

export const matchesAnyHost = (hostname: string, patterns: string[]): boolean =>
  Array.some(patterns, (pattern) => matchesHostPattern(hostname, pattern))

export const matchesAnyPathPrefix = (pathname: string, prefixes: string[]): boolean =>
  Array.isReadonlyArrayEmpty(prefixes) || Array.some(prefixes, (prefix) => String.startsWith(prefix)(pathname))

const errorResponse = (status: number, message: string): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.text(message, {
    headers: { 'cache-control': 'no-store' },
    status,
  })

export const executeProxy = (
  proxy: ProxyHandler,
  context: ProxyRequestContext,
): Effect.Effect<HttpServerResponse.HttpServerResponse, never, UpstreamTransport> =>
  Effect.gen(function* () {
    const decision = yield* proxy.authorize(context)
    return yield* Match.value(decision).pipe(
      Match.tagsExhaustive({
        Forward: ({ bodyOverride, headers }) =>
          Effect.gen(function* () {
            const transport = yield* UpstreamTransport
            return yield* transport.forward({
              bodyOverride,
              headers,
              request: context.request,
              targetUrl: context.targetUrl,
            })
          }),
        Reject: ({ message, status }) => Effect.succeed(errorResponse(status, message)),
      }),
    )
  }).pipe(
    Effect.catchTags({
      ConfigError: () => Effect.succeed(errorResponse(httpStatusServiceUnavailable, 'Required secret is unavailable')),
      GitHubAppAuthFailure: () =>
        Effect.succeed(errorResponse(httpStatusBadGateway, 'GitHub App authentication failed')),
      ProxyConfigInvalid: () =>
        Effect.succeed(errorResponse(httpStatusInternalServerError, 'Proxy configuration error')),
      ProxyForbidden: (error) => Effect.succeed(errorResponse(httpStatusForbidden, error.reason)),
      TursoAuthFailure: () => Effect.succeed(errorResponse(httpStatusBadGateway, 'Turso authentication failed')),
      UpstreamFailure: () => Effect.succeed(errorResponse(httpStatusBadGateway, 'Upstream request failed')),
    }),
  )

export interface InjectHeaderOptions {
  headers: Headers.Headers
  headerName: string
  headerValue: string
  stripHeaders?: string[] | undefined
}

export const withInjectedHeader = ({
  headerName,
  headers,
  headerValue,
  stripHeaders = [],
}: InjectHeaderOptions): Headers.Headers => {
  const cleaned = Array.reduce(stripHeaders, headers, (acc, key) => Headers.remove(acc, key))
  return Headers.set(cleaned, headerName, headerValue)
}
