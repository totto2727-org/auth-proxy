import { Effect, Redacted, Schema } from 'effect'
import type { Config } from 'effect'
import { HttpRouter } from 'effect/http'
import type { HttpServerRequest, HttpServerResponse } from 'effect/http'

import { secretConfig } from './config.ts'
import type { SecretName } from './config.ts'
import { forwardWithInjectedHeader, SafePathSegment } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'
import type { UpstreamError, UpstreamTransport } from './upstream.ts'

const CloudflareAccountParams = Schema.Struct({
  accountId: SafePathSegment,
})

const decodeCloudflareAccountParams = HttpRouter.schemaPathParams(CloudflareAccountParams)

const injectBearerToken = (
  secretName: SecretName,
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

export const cloudflareBrowserRoutes = [
  HttpRouter.route(
    '*',
    '/client/v4/accounts/:accountId/browser-rendering/*',
    Effect.gen(function* () {
      yield* decodeCloudflareAccountParams
      return yield* injectBearerToken('CLOUDFLARE_BROWSER_RUN_TOKEN')
    }),
  ),
]

export const context7Routes = [HttpRouter.route('*', '/*', injectBearerToken('CONTEXT7_API_KEY'))]
export const monidRoutes = [HttpRouter.route('*', '/*', injectBearerToken('MONID_API_KEY'))]
export const projektorRoutes = [HttpRouter.route('*', '/*', injectBearerToken('PROJEKTOR_API_TOKEN'))]
