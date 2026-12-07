import { Array, Effect, Option, Redacted, String } from 'effect'

import { makeDomainProxyError, makeProxyDecision, matchesHostPattern, withInjectedHeader } from './proxy.ts'
import type { ProxyHandler } from './proxy.ts'
import { SecretStore } from './secrets.ts'
import type { TursoDbTokenProviderShape } from './turso-token.ts'

export const defaultTursoOrganizations: string[] = ['totto2727', 'totto2727-ai', 'totto2727-org']

const tursoSuffix = '.turso.io'
const hyphenSeparator = '-'
const zeroIndex = 0
const notFoundIndex = -1
const stepOne = 1

export interface TursoDatabaseTarget {
  org: string
  dbName: string
}

export const parseTursoDatabaseHost = (
  hostname: string,
  knownOrganizations: string[] = defaultTursoOrganizations,
): Option.Option<TursoDatabaseTarget> => {
  const normalized = String.toLowerCase(hostname)
  if (!String.endsWith(tursoSuffix)(normalized) || normalized.length <= tursoSuffix.length) {
    return Option.none()
  }
  const label = String.slice(zeroIndex, normalized.length - tursoSuffix.length)(normalized)
  if (String.includes('.')(label)) {
    return Option.none()
  }
  const sortedOrgs = [...knownOrganizations].toSorted((left, right) => right.length - left.length)
  const matchedOrg = Array.findFirst(sortedOrgs, (org) => {
    const suffix = `${hyphenSeparator}${String.toLowerCase(org)}`
    return String.endsWith(suffix)(label) && label.length > suffix.length
  })
  if (Option.isSome(matchedOrg)) {
    const org = String.toLowerCase(matchedOrg.value)
    const dbName = String.slice(zeroIndex, label.length - org.length - stepOne)(label)
    return Option.some({ dbName, org })
  }
  const lastHyphen = label.lastIndexOf(hyphenSeparator)
  if (lastHyphen <= zeroIndex || lastHyphen >= label.length - stepOne || lastHyphen === notFoundIndex) {
    return Option.none()
  }
  const dbName = String.slice(zeroIndex, lastHyphen)(label)
  const org = String.slice(lastHyphen + stepOne)(label)
  return Option.some({ dbName, org })
}

const isTursoHttpsDataPlanePath = (pathname: string): boolean =>
  pathname === '/v2' ||
  String.startsWith('/v2/pipeline')(pathname) ||
  pathname === '/v3' ||
  String.startsWith('/v3/pipeline')(pathname)

export interface TursoProxyConfig {
  knownOrganizations?: string[] | undefined
  tokenProvider: TursoDbTokenProviderShape
}

export const makeTursoProxy = (config: TursoProxyConfig): ProxyHandler => {
  const knownOrganizations = config.knownOrganizations ?? defaultTursoOrganizations

  return {
    authorize: ({ request, targetUrl }) => {
      const host = String.toLowerCase(targetUrl.hostname)
      if (host === 'api.turso.tech') {
        return Effect.gen(function* () {
          const secrets = yield* SecretStore
          const apiToken = yield* secrets.get('TURSO_API_TOKEN')
          return makeProxyDecision.Forward({
            headers: withInjectedHeader({
              headerName: 'authorization',
              headers: request.headers,
              headerValue: `Bearer ${Redacted.value(apiToken)}`,
              stripHeaders: ['authorization'],
            }),
          })
        })
      }
      const parsed = parseTursoDatabaseHost(host, knownOrganizations)
      if (Option.isNone(parsed)) {
        return Effect.fail(
          makeDomainProxyError.ProxyForbidden({
            reason: `Could not parse Turso database target from host ${host}`,
          }),
        )
      }
      return Effect.map(config.tokenProvider.getDatabaseToken(parsed.value.org, parsed.value.dbName), (jwt) =>
        makeProxyDecision.Forward({
          headers: withInjectedHeader({
            headerName: 'authorization',
            headers: request.headers,
            headerValue: `Bearer ${Redacted.value(jwt)}`,
            stripHeaders: ['authorization'],
          }),
        }),
      )
    },
    matches: ({ targetUrl }) => {
      const host = String.toLowerCase(targetUrl.hostname)
      if (host === 'api.turso.tech') {
        return true
      }
      return matchesHostPattern(host, '*.turso.io') && isTursoHttpsDataPlanePath(targetUrl.pathname)
    },
    name: 'turso',
  }
}
