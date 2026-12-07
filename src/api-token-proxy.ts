import { Effect, Option, Predicate, Redacted, String } from 'effect'

import { optionalSecretConfig, secretConfig } from './config.ts'
import type { SecretName } from './config.ts'
import { makeProxyDecision, matchesAnyHost, matchesAnyPathPrefix, withInjectedHeader } from './proxy.ts'
import type { ProxyHandler, ProxyRequestContext } from './proxy.ts'

export interface ApiTokenProxyConfig {
  name: string
  hosts: string[]
  pathPrefixes?: string[] | undefined
  pathPredicate?: ((pathname: string) => boolean) | undefined
  secretName: SecretName
  headerName?: string | undefined
  headerPrefix?: string | undefined
  stripHeaders?: string[] | undefined
  markerHeaderName?: string | undefined
  markerSecretName?: SecretName | undefined
}

const matchesMarker = (
  context: ProxyRequestContext,
  markerHeaderName: string | undefined,
  markerSecretName: SecretName | undefined,
): Effect.Effect<boolean> => {
  if (Predicate.isNullish(markerHeaderName) || Predicate.isNullish(markerSecretName)) {
    return Effect.succeed(true)
  }
  return Effect.gen(function* () {
    const expected = yield* optionalSecretConfig(markerSecretName).pipe(Effect.orElseSucceed(() => Option.none()))
    if (Option.isNone(expected)) {
      return true
    }
    const provided = context.request.headers[String.toLowerCase(markerHeaderName)]
    return provided === Redacted.value(expected.value)
  })
}

export const makeApiTokenProxy = (config: ApiTokenProxyConfig): ProxyHandler => {
  const headerName = config.headerName ?? 'authorization'
  const headerPrefix = config.headerPrefix ?? 'Bearer '
  const pathPrefixes = config.pathPrefixes ?? []
  const stripHeaders = config.stripHeaders ?? [headerName]

  return {
    authorize: (context) =>
      Effect.gen(function* () {
        const shouldInject = yield* matchesMarker(context, config.markerHeaderName, config.markerSecretName)
        if (!shouldInject) {
          return makeProxyDecision.Forward({ headers: context.request.headers })
        }
        const secret = yield* secretConfig(config.secretName)
        const headers = withInjectedHeader({
          headerName,
          headers: context.request.headers,
          headerValue: `${headerPrefix}${Redacted.value(secret)}`,
          stripHeaders,
        })
        return makeProxyDecision.Forward({ headers })
      }),
    matches: ({ targetUrl }) =>
      matchesAnyHost(targetUrl.hostname, config.hosts) &&
      matchesAnyPathPrefix(targetUrl.pathname, pathPrefixes) &&
      (Predicate.isNullish(config.pathPredicate) || config.pathPredicate(targetUrl.pathname)),
    name: config.name,
  }
}

export interface DefaultApiTokenProxyOptions {
  monidHosts?: string[] | undefined
  projektorHosts?: string[] | undefined
}

const isCloudflareBrowserRunPath = (pathname: string): boolean =>
  String.startsWith('/client/v4/accounts/')(pathname) && String.includes('/browser-rendering')(pathname)

export const makeDefaultApiTokenProxies = (options?: DefaultApiTokenProxyOptions): ProxyHandler[] => [
  makeApiTokenProxy({
    headerName: 'authorization',
    headerPrefix: 'Bearer ',
    hosts: ['api.cloudflare.com'],
    name: 'cloudflare-browser-run',
    pathPredicate: isCloudflareBrowserRunPath,
    secretName: 'CLOUDFLARE_BROWSER_RUN_TOKEN',
  }),
  makeApiTokenProxy({
    headerName: 'authorization',
    headerPrefix: 'Bearer ',
    hosts: ['context7.com', 'mcp.context7.com'],
    name: 'context7',
    secretName: 'CONTEXT7_API_KEY',
  }),
  makeApiTokenProxy({
    headerName: 'authorization',
    headerPrefix: 'Bearer ',
    hosts: options?.monidHosts ?? ['api.monid.ai'],
    name: 'monid',
    secretName: 'MONID_API_KEY',
  }),
  makeApiTokenProxy({
    headerName: 'authorization',
    headerPrefix: 'Bearer ',
    hosts: options?.projektorHosts ?? ['projektor-api.totto2727.dev'],
    name: 'projektor',
    secretName: 'PROJEKTOR_API_TOKEN',
  }),
]
