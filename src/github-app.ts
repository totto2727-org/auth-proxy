import {
  Array,
  Clock,
  Context,
  DateTime,
  Effect,
  Layer,
  Option,
  Predicate,
  Record,
  Redacted,
  Result,
  Schema,
  String,
  SynchronizedRef,
} from 'effect'
import { KeyFormat, Signature } from 'effect/crypto'
import { Base64Url } from 'effect/encoding'
import { HttpClient, HttpClientRequest, HttpClientResponse } from 'effect/http'

import { GitHubCredentials } from './github-credentials.ts'
import type { GitHubCredentialsShape } from './github-credentials.ts'
import { isAllowedGitHubOwner } from './github-owner.ts'
import { AuthProxyPolicy } from './policy.ts'
import { makeDomainProxyError } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'

const jwtIssuedAtSkewSeconds = 60
const jwtLifetimeSeconds = 540
const tokenRefreshMarginMillis = 300_000
const installationCacheTtlMillis = 600_000
const millisPerSecond = 1000
const textEncoder = new TextEncoder()

const InstallationTokenResponse = Schema.Struct({
  expires_at: Schema.String,
  token: Schema.String,
})

const InstallationEntry = Schema.Struct({
  account: Schema.NullOr(
    Schema.Struct({
      login: Schema.String,
    }),
  ),
  id: Schema.Number,
})

const InstallationsResponse = Schema.Array(InstallationEntry)

const decodeInstallationTokenResponse = HttpClientResponse.schemaBodyJson(InstallationTokenResponse)
const decodeInstallationsResponse = HttpClientResponse.schemaBodyJson(InstallationsResponse)

interface CachedToken {
  token: Redacted.Redacted
  expiresAtMillis: number
}

interface InstallationsCache {
  byOwner: Record<string, number>
  fetchedAtMillis: number
}

/*
 * `refreshOnMiss` re-fetches the installation list when a fresh cache lacks the owner, so a newly installed owner works
 * at once for writes. `trustFreshCache` treats a fresh cache miss as "not installed" so reads to uninstalled allowed
 * owners do not call `GET /app/installations` on every request.
 */
type InstallationCacheMissPolicy = 'refreshOnMiss' | 'trustFreshCache'

const normalizeGitHubOwner = (owner: string): string => String.toLowerCase(String.trim(owner))

export interface GitHubAppTokenProviderShape {
  // Write path: fails with `ProxyForbidden` unless the owner is allowed and has the App installed.
  getInstallationTokenForOwner: (
    owner: string,
  ) => Effect.Effect<Redacted.Redacted, DomainProxyError, GitHubCredentials | Signature.Signature>
  // Read path: returns `Option.none()` when the owner is not allowed or has no App installation.
  findInstallationTokenForOwner: (
    owner: string,
  ) => Effect.Effect<Option.Option<Redacted.Redacted>, DomainProxyError, GitHubCredentials | Signature.Signature>
}

export class GitHubAppTokenProvider extends Context.Service<GitHubAppTokenProvider, GitHubAppTokenProviderShape>()(
  'auth-proxy/GitHubAppTokenProvider',
) {}

// GitHub Apps issue PKCS#1 ("BEGIN RSA PRIVATE KEY") PEM keys by default, while some environments provide PKCS#8.
const decodeGitHubPrivateKey = (
  pem: string,
): Effect.Effect<Signature.PrivateKey<Signature.RsaPkcs1v15>, DomainProxyError> => {
  const normalized = String.replaceAll('\r', '')(String.trim(pem))
  if (String.includes('BEGIN RSA PRIVATE KEY')(normalized)) {
    return KeyFormat.decodePrivate(KeyFormat.pem(KeyFormat.pkcs1), Signature.rsaPkcs1v15Sha256, normalized).pipe(
      Effect.mapError((cause) =>
        makeDomainProxyError.GitHubAppAuthFailure({
          cause,
          message: 'Failed to decode PKCS#1 GitHub App private key',
        }),
      ),
    )
  }
  if (String.includes('BEGIN PRIVATE KEY')(normalized)) {
    return KeyFormat.decodePrivate(KeyFormat.pem(KeyFormat.pkcs8), Signature.rsaPkcs1v15Sha256, normalized).pipe(
      Effect.mapError((cause) =>
        makeDomainProxyError.GitHubAppAuthFailure({
          cause,
          message: 'Failed to decode PKCS#8 GitHub App private key',
        }),
      ),
    )
  }
  return Effect.fail(
    makeDomainProxyError.GitHubAppAuthFailure({
      cause: undefined,
      message: 'Unsupported GitHub App private key PEM format',
    }),
  )
}

export const createGitHubAppJwt = (
  appId: string,
  privateKeyPem: string,
  nowMillis: number,
): Effect.Effect<string, DomainProxyError, Signature.Signature> =>
  Effect.gen(function* () {
    const signatureService = yield* Signature.Signature
    const privateKey = yield* decodeGitHubPrivateKey(privateKeyPem)
    const nowSeconds = Math.floor(nowMillis / millisPerSecond)
    const header = Base64Url.encode(JSON.stringify({ alg: 'RS256', typ: 'JWT' }))
    const payload = Base64Url.encode(
      JSON.stringify({
        exp: nowSeconds + jwtLifetimeSeconds,
        iat: nowSeconds - jwtIssuedAtSkewSeconds,
        iss: appId,
      }),
    )
    const signingInput = `${header}.${payload}`
    const signed = yield* signatureService.sign(privateKey, textEncoder.encode(signingInput)).pipe(
      Effect.mapError((cause) =>
        makeDomainProxyError.GitHubAppAuthFailure({
          cause,
          message: 'Failed to sign GitHub App JWT',
        }),
      ),
    )
    return `${signingInput}.${Base64Url.encode(signed)}`
  })

const parseExpiresAtMillis = (iso: string): Effect.Effect<number, DomainProxyError> => {
  const parsed = DateTime.make(iso)
  return Option.isNone(parsed)
    ? Effect.fail(
        makeDomainProxyError.GitHubAppAuthFailure({
          cause: undefined,
          message: `Invalid installation token expires_at: ${iso}`,
        }),
      )
    : Effect.succeed(DateTime.toEpochMillis(parsed.value))
}

const signCurrentAppJwt = (
  credentials: GitHubCredentialsShape,
): Effect.Effect<string, DomainProxyError, Signature.Signature> =>
  Effect.gen(function* () {
    const [appId, privateKey] = yield* Effect.all([credentials.appId, credentials.appPrivateKey])
    const nowMillis = yield* Clock.currentTimeMillis
    return yield* createGitHubAppJwt(appId, Redacted.value(privateKey), nowMillis)
  })

const githubAppHeaders = (jwt: string): Record<string, string> => ({
  accept: 'application/vnd.github+json',
  authorization: `Bearer ${jwt}`,
  'user-agent': 'totto2727-auth-proxy',
  'x-github-api-version': '2022-11-28',
})

const fetchInstallationsByOwner = (
  apiBaseUrl: string,
  httpClient: HttpClient.HttpClient,
  credentials: GitHubCredentialsShape,
): Effect.Effect<InstallationsCache, DomainProxyError, Signature.Signature> =>
  Effect.gen(function* () {
    const jwt = yield* signCurrentAppJwt(credentials)
    const request = HttpClientRequest.get(`${apiBaseUrl}/app/installations?per_page=100`).pipe(
      HttpClientRequest.setHeaders(githubAppHeaders(jwt)),
    )
    const decoded = yield* httpClient.execute(request).pipe(
      Effect.flatMap(HttpClientResponse.filterStatusOk),
      Effect.flatMap(decodeInstallationsResponse),
      Effect.mapError((cause) =>
        makeDomainProxyError.GitHubAppAuthFailure({
          cause,
          message: 'Failed to fetch and decode GitHub App installations',
        }),
      ),
    )
    const pairs = Array.filterMap(decoded, (entry) =>
      Predicate.isNotNullish(entry.account)
        ? Result.succeed([String.toLowerCase(entry.account.login), entry.id] as [string, number])
        : Result.failVoid,
    )
    const fetchedAtMillis = yield* Clock.currentTimeMillis
    return {
      byOwner: Record.fromEntries(pairs),
      fetchedAtMillis,
    }
  })

interface RequestInstallationTokenInput {
  apiBaseUrl: string
  credentials: GitHubCredentialsShape
  installationId: number
  httpClient: HttpClient.HttpClient
}

const requestInstallationToken = ({
  apiBaseUrl,
  credentials,
  httpClient,
  installationId,
}: RequestInstallationTokenInput): Effect.Effect<CachedToken, DomainProxyError, Signature.Signature> =>
  Effect.gen(function* () {
    const jwt = yield* signCurrentAppJwt(credentials)
    const endpoint = `${apiBaseUrl}/app/installations/${installationId}/access_tokens`
    const request = HttpClientRequest.post(endpoint).pipe(HttpClientRequest.setHeaders(githubAppHeaders(jwt)))
    const decoded = yield* httpClient.execute(request).pipe(
      Effect.flatMap(HttpClientResponse.filterStatusOk),
      Effect.flatMap(decodeInstallationTokenResponse),
      Effect.mapError((cause) =>
        makeDomainProxyError.GitHubAppAuthFailure({
          cause,
          message: 'Failed to fetch and decode GitHub App installation token',
        }),
      ),
    )
    const expiresAtMillis = yield* parseExpiresAtMillis(decoded.expires_at)
    return {
      expiresAtMillis,
      token: Redacted.make(decoded.token),
    }
  })

interface LookupInstallationIdInput {
  appId: string
  cacheMissPolicy: InstallationCacheMissPolicy
  credentials: GitHubCredentialsShape
  normalizedOwner: string
}

export const GitHubAppTokenProviderLive: Layer.Layer<
  GitHubAppTokenProvider,
  never,
  HttpClient.HttpClient | AuthProxyPolicy
> = Layer.effect(
  GitHubAppTokenProvider,
  Effect.gen(function* () {
    const httpClient = yield* HttpClient.HttpClient
    const policy = yield* AuthProxyPolicy
    // Cache entries are keyed by appId (and owner) so no env object or GitHubCredentials instance is retained.
    const installationsRef = yield* SynchronizedRef.make<Record<string, InstallationsCache>>(Record.empty())
    const tokensRef = yield* SynchronizedRef.make<Record<string, CachedToken>>(Record.empty())

    const lookupInstallationId = ({
      appId,
      cacheMissPolicy,
      credentials,
      normalizedOwner,
    }: LookupInstallationIdInput): Effect.Effect<Option.Option<number>, DomainProxyError, Signature.Signature> =>
      SynchronizedRef.modifyEffect(installationsRef, (currentMap) =>
        Effect.gen(function* () {
          const nowMillis = yield* Clock.currentTimeMillis
          const current = Record.get(currentMap, appId)
          const isFresh =
            Option.isSome(current) && nowMillis - current.value.fetchedAtMillis < installationCacheTtlMillis
          if (isFresh) {
            const cached = Record.get(current.value.byOwner, normalizedOwner)
            if (Option.isSome(cached) || cacheMissPolicy === 'trustFreshCache') {
              return [cached, currentMap] as const
            }
          }
          const refreshed = yield* fetchInstallationsByOwner(policy.githubApiBaseUrl, httpClient, credentials)
          return [Record.get(refreshed.byOwner, normalizedOwner), Record.set(currentMap, appId, refreshed)] as const
        }),
      )

    const issueInstallationToken = (
      normalizedOwner: string,
      cacheMissPolicy: InstallationCacheMissPolicy,
    ): Effect.Effect<Option.Option<Redacted.Redacted>, DomainProxyError, GitHubCredentials | Signature.Signature> =>
      Effect.gen(function* () {
        const credentials = yield* GitHubCredentials
        const appId = yield* credentials.appId
        const tokenKey = `${appId}:${normalizedOwner}`
        return yield* SynchronizedRef.modifyEffect(tokensRef, (currentMap) =>
          Effect.gen(function* () {
            const nowMillis = yield* Clock.currentTimeMillis
            const existing = Record.get(currentMap, tokenKey)
            if (Option.isSome(existing) && existing.value.expiresAtMillis - tokenRefreshMarginMillis > nowMillis) {
              return [Option.some(existing.value.token), currentMap] as const
            }
            const installationId = yield* lookupInstallationId({
              appId,
              cacheMissPolicy,
              credentials,
              normalizedOwner,
            })
            if (Option.isNone(installationId)) {
              return [Option.none<Redacted.Redacted>(), currentMap] as const
            }
            const fresh = yield* requestInstallationToken({
              apiBaseUrl: policy.githubApiBaseUrl,
              credentials,
              httpClient,
              installationId: installationId.value,
            })
            return [Option.some(fresh.token), Record.set(currentMap, tokenKey, fresh)] as const
          }),
        )
      })

    const getInstallationTokenForOwner = (
      owner: string,
    ): Effect.Effect<Redacted.Redacted, DomainProxyError, GitHubCredentials | Signature.Signature> =>
      Effect.gen(function* () {
        const normalizedOwner = normalizeGitHubOwner(owner)
        if (!isAllowedGitHubOwner(normalizedOwner, policy.githubAllowedOwners)) {
          return yield* Effect.fail(
            makeDomainProxyError.ProxyForbidden({
              reason: `GitHub App token issuance is restricted to allowed owners (rejected: ${owner})`,
            }),
          )
        }
        const token = yield* issueInstallationToken(normalizedOwner, 'refreshOnMiss')
        if (Option.isNone(token)) {
          return yield* Effect.fail(
            makeDomainProxyError.ProxyForbidden({
              reason: `GitHub App is not installed on allowed owner ${normalizedOwner}`,
            }),
          )
        }
        return token.value
      })

    const findInstallationTokenForOwner = (
      owner: string,
    ): Effect.Effect<Option.Option<Redacted.Redacted>, DomainProxyError, GitHubCredentials | Signature.Signature> => {
      const normalizedOwner = normalizeGitHubOwner(owner)
      return isAllowedGitHubOwner(normalizedOwner, policy.githubAllowedOwners)
        ? issueInstallationToken(normalizedOwner, 'trustFreshCache')
        : Effect.succeed(Option.none())
    }

    return { findInstallationTokenForOwner, getInstallationTokenForOwner }
  }),
)

export const GitHubAppTokenProviderStatic = (
  token: string | Redacted.Redacted,
): Layer.Layer<GitHubAppTokenProvider, never, AuthProxyPolicy> =>
  Layer.effect(
    GitHubAppTokenProvider,
    Effect.gen(function* () {
      const policy = yield* AuthProxyPolicy
      const redactedToken = Predicate.isString(token) ? Redacted.make(token) : token
      return {
        findInstallationTokenForOwner: (owner) =>
          Effect.succeed(
            isAllowedGitHubOwner(owner, policy.githubAllowedOwners) ? Option.some(redactedToken) : Option.none(),
          ),
        getInstallationTokenForOwner: (owner) =>
          isAllowedGitHubOwner(owner, policy.githubAllowedOwners)
            ? Effect.succeed(redactedToken)
            : Effect.fail(
                makeDomainProxyError.ProxyForbidden({
                  reason: `GitHub App token issuance is restricted to allowed owners (rejected: ${owner})`,
                }),
              ),
      }
    }),
  )
