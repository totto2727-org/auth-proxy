import { Context, Effect, Layer, Match, Predicate, String } from 'effect'

import { decodeNonEmptyString } from './config.ts'
import { makeDomainProxyError } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'

const hostnamePattern = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/iu

export type NixCacheAccessTarget = 'readWrite' | 'readOnly'

export interface NixCacheAccessConfigEnv {
  CF_ACCESS_AUD?: string | undefined
  CF_ACCESS_READ_AUD?: string | undefined
  CF_ACCESS_TEAM_DOMAIN?: string | undefined
}

export interface ValidatedAccessConfig {
  aud: string
  teamDomain: string
}

export interface NixCacheAccessConfigShape {
  configFor: (target: NixCacheAccessTarget) => Effect.Effect<ValidatedAccessConfig, DomainProxyError>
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

interface TargetAudSpec {
  label: string
  otherRaw: string | undefined
  raw: string | undefined
}

const audSpecForTarget = (env: NixCacheAccessConfigEnv, target: NixCacheAccessTarget): TargetAudSpec =>
  Match.value(target).pipe(
    Match.when('readWrite', () => ({
      label: 'CF_ACCESS_AUD',
      otherRaw: env.CF_ACCESS_READ_AUD,
      raw: env.CF_ACCESS_AUD,
    })),
    Match.when('readOnly', () => ({
      label: 'CF_ACCESS_READ_AUD',
      otherRaw: env.CF_ACCESS_AUD,
      raw: env.CF_ACCESS_READ_AUD,
    })),
    Match.exhaustive,
  )

export const makeNixCacheAccessConfig = (env: NixCacheAccessConfigEnv): NixCacheAccessConfigShape => ({
  configFor: (target) =>
    Effect.gen(function* () {
      const teamDomain = yield* validateTeamDomain(env.CF_ACCESS_TEAM_DOMAIN)
      const spec = audSpecForTarget(env, target)
      const aud = yield* decodeNonEmptyString(spec.raw, spec.label)
      if (Predicate.isNotNullish(spec.otherRaw)) {
        const otherTrimmed = String.trim(spec.otherRaw)
        if (!String.isEmpty(otherTrimmed) && otherTrimmed === aud) {
          return yield* Effect.fail(
            makeDomainProxyError.ProxyConfigInvalid({
              reason: 'CF_ACCESS_AUD and CF_ACCESS_READ_AUD must not be identical',
            }),
          )
        }
      }
      return { aud, teamDomain }
    }),
})

export const makeNixCacheAccessConfigLayer = (env: NixCacheAccessConfigEnv): Layer.Layer<NixCacheAccessConfig> =>
  Layer.succeed(NixCacheAccessConfig, makeNixCacheAccessConfig(env))
