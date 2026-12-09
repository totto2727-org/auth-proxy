import { Array, Effect, Option, Redacted, String } from 'effect'
import { HttpRouter, HttpServerRequest } from 'effect/http'

import { secretConfig } from './config.ts'
import { AuthProxyPolicy } from './policy.ts'
import { forwardWithInjectedHeader, makeDomainProxyError, resolveTargetUrl } from './proxy.ts'
import { TursoDbTokenProvider } from './turso-token.ts'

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
  knownOrganizations: string[],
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

const authorizeTursoDataPlane = Effect.gen(function* () {
  const request = yield* HttpServerRequest.HttpServerRequest
  const policy = yield* AuthProxyPolicy
  const targetUrl = resolveTargetUrl(request)
  if (Option.isNone(targetUrl)) {
    return yield* Effect.fail(makeDomainProxyError.ProxyConfigInvalid({ reason: 'Missing Turso target URL' }))
  }
  const parsed = parseTursoDatabaseHost(targetUrl.value.hostname, policy.tursoOrganizations)
  if (Option.isNone(parsed)) {
    return yield* Effect.fail(
      makeDomainProxyError.ProxyForbidden({
        reason: `Could not parse Turso database target from host ${targetUrl.value.hostname}`,
      }),
    )
  }
  const tokenProvider = yield* TursoDbTokenProvider
  const jwt = yield* tokenProvider.getDatabaseToken(parsed.value.org, parsed.value.dbName)
  return yield* forwardWithInjectedHeader({
    headerName: 'authorization',
    headerValue: `Bearer ${Redacted.value(jwt)}`,
  })
})

export const tursoPlatformRoutes = [
  HttpRouter.route(
    '*',
    '/*',
    Effect.gen(function* () {
      const apiToken = yield* secretConfig('TURSO_API_TOKEN')
      return yield* forwardWithInjectedHeader({
        headerName: 'authorization',
        headerValue: `Bearer ${Redacted.value(apiToken)}`,
      })
    }),
  ),
]

export const tursoDataPlaneRoutes = [
  HttpRouter.route('*', '/v2', authorizeTursoDataPlane),
  HttpRouter.route('*', '/v2/pipeline/*', authorizeTursoDataPlane),
  HttpRouter.route('*', '/v3', authorizeTursoDataPlane),
  HttpRouter.route('*', '/v3/pipeline/*', authorizeTursoDataPlane),
]
