import { Context, Effect, Layer, Predicate, String } from 'effect'

import { decodeNonEmptyString } from './config.ts'
import { makeDomainProxyError } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'

const hostnamePattern = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/iu

export interface NixCacheAccessConfigEnv {
  CF_ACCESS_AUD?: string | undefined
  CF_ACCESS_TEAM_DOMAIN?: string | undefined
}

export interface ValidatedAccessConfig {
  aud: string
  teamDomain: string
}

export interface NixCacheAccessConfigShape {
  config: Effect.Effect<ValidatedAccessConfig, DomainProxyError>
}

export class NixCacheAccessConfig extends Context.Service<NixCacheAccessConfig, NixCacheAccessConfigShape>()(
  'auth-proxy/NixCacheAccessConfig',
) {}

const validateTeamDomain = (rawDomain: string | undefined): Effect.Effect<string, DomainProxyError> =>
  Effect.gen(function* () {
    const trimmed = yield* decodeNonEmptyString(rawDomain, 'CF_ACCESS_TEAM_DOMAIN')
    const normalized = String.toLowerCase(trimmed)
    const parsed = URL.parse(`https://${normalized}`)
    const isValidHostname =
      hostnamePattern.test(normalized) &&
      Predicate.isNotNullish(parsed) &&
      parsed.hostname === normalized &&
      parsed.pathname === '/' &&
      String.isEmpty(parsed.port) &&
      String.isEmpty(parsed.search) &&
      String.isEmpty(parsed.hash)
    if (!isValidHostname) {
      return yield* Effect.fail(
        makeDomainProxyError.ProxyConfigInvalid({ reason: 'Invalid CF_ACCESS_TEAM_DOMAIN hostname' }),
      )
    }
    return normalized
  })

export const makeNixCacheAccessConfig = (env: NixCacheAccessConfigEnv): NixCacheAccessConfigShape => ({
  config: Effect.gen(function* () {
    const teamDomain = yield* validateTeamDomain(env.CF_ACCESS_TEAM_DOMAIN)
    const aud = yield* decodeNonEmptyString(env.CF_ACCESS_AUD, 'CF_ACCESS_AUD')
    return { aud, teamDomain }
  }),
})

export const makeNixCacheAccessConfigLayer = (env: NixCacheAccessConfigEnv): Layer.Layer<NixCacheAccessConfig> =>
  Layer.succeed(NixCacheAccessConfig, makeNixCacheAccessConfig(env))
