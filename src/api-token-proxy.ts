import { Effect, Predicate, Redacted, String } from 'effect'

import { secretConfig } from './config.ts'
import type { SecretName } from './config.ts'
import { makeProxyDecision, matchesAnyHost, matchesAnyPathPrefix, withInjectedHeader } from './proxy.ts'
import type { ProxyHandler } from './proxy.ts'

export interface ApiTokenProxyConfig {
  name: string
  hosts: string[]
  pathPrefixes?: string[] | undefined
  pathPredicate?: ((pathname: string) => boolean) | undefined
  secretName: SecretName
  headerName?: string | undefined
  headerPrefix?: string | undefined
  stripHeaders?: string[] | undefined
}

export const makeApiTokenProxy = (config: ApiTokenProxyConfig): ProxyHandler => {
  const headerName = config.headerName ?? 'authorization'
  const headerPrefix = config.headerPrefix ?? 'Bearer '
  const pathPrefixes = config.pathPrefixes ?? []
  const stripHeaders = config.stripHeaders ?? [headerName]

  return {
    authorize: (context) =>
      Effect.gen(function* () {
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

const isCloudflareBrowserRunPath = (pathname: string): boolean =>
  String.startsWith('/client/v4/accounts/')(pathname) && String.includes('/browser-rendering')(pathname)

export const makeDefaultApiTokenProxies = (): ProxyHandler[] => [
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
    hosts: ['api.monid.ai'],
    name: 'monid',
    secretName: 'MONID_API_KEY',
  }),
  makeApiTokenProxy({
    headerName: 'authorization',
    headerPrefix: 'Bearer ',
    hosts: ['projektor-api.totto2727.dev'],
    name: 'projektor',
    secretName: 'PROJEKTOR_API_TOKEN',
  }),
]
