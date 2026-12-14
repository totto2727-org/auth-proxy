import { Effect, Redacted } from 'effect'
import type { HttpServerRequest, HttpServerResponse } from 'effect/http'

import { UpstreamBearerToken } from './config.ts'
import { forwardWithInjectedHeader } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'
import type { UpstreamError, UpstreamTransport } from './upstream.ts'

export const injectBearerToken: Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  DomainProxyError | UpstreamError,
  HttpServerRequest.HttpServerRequest | UpstreamBearerToken | UpstreamTransport
> = Effect.gen(function* () {
  const bearerToken = yield* UpstreamBearerToken
  const secret = yield* bearerToken.token
  return yield* forwardWithInjectedHeader({
    headerName: 'authorization',
    headerValue: `Bearer ${Redacted.value(secret)}`,
  })
})
