import { Effect, Redacted } from 'effect'
import type { Config } from 'effect'
import type { HttpServerRequest, HttpServerResponse } from 'effect/http'

import { secretConfig } from './config.ts'
import type { ApiTokenSecretName } from './config.ts'
import { forwardWithInjectedHeader } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'
import type { UpstreamError, UpstreamTransport } from './upstream.ts'

export const injectBearerToken = (
  secretName: ApiTokenSecretName,
): Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  Config.ConfigError | DomainProxyError | UpstreamError,
  HttpServerRequest.HttpServerRequest | UpstreamTransport
> =>
  Effect.gen(function* () {
    const secret = yield* secretConfig(secretName)
    return yield* forwardWithInjectedHeader({
      headerName: 'authorization',
      headerValue: `Bearer ${Redacted.value(secret)}`,
    })
  })
