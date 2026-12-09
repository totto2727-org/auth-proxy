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

import { ghAppIdConfig, secretConfig } from './config.ts'
import { defaultGitHubAllowedOwners, isAllowedGitHubOwner } from './github-owner.ts'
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

export interface GitHubAppTokenProviderShape {
  getInstallationTokenForOwner: (owner: string) => Effect.Effect<Redacted.Redacted, DomainProxyError>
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

interface SignGitHubAppJwtInput {
  signatureService: Context.Service.Shape<typeof Signature.Signature>
  appId: string
  privateKeyPem: string
  nowMillis: number
}

const signGitHubAppJwt = ({
  appId,
  nowMillis,
  privateKeyPem,
  signatureService,
}: SignGitHubAppJwtInput): Effect.Effect<string, DomainProxyError> =>
  Effect.gen(function* () {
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

export const createGitHubAppJwt = (
  appId: string,
  privateKeyPem: string,
  nowMillis: number,
): Effect.Effect<string, DomainProxyError, Signature.Signature> =>
  Effect.gen(function* () {
    const signatureService = yield* Signature.Signature
    return yield* signGitHubAppJwt({ appId, nowMillis, privateKeyPem, signatureService })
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
  signatureService: Context.Service.Shape<typeof Signature.Signature>,
): Effect.Effect<string, DomainProxyError> =>
  Effect.gen(function* () {
    const [appId, privateKey] = yield* Effect.all([ghAppIdConfig, secretConfig('GH_APP_PRIVATE_KEY')]).pipe(
      Effect.mapError((cause) =>
        makeDomainProxyError.GitHubAppAuthFailure({
          cause,
          message: 'Missing GitHub App configuration',
        }),
      ),
    )
    const nowMillis = yield* Clock.currentTimeMillis
    return yield* signGitHubAppJwt({
      appId,
      nowMillis,
      privateKeyPem: Redacted.value(privateKey),
      signatureService,
    })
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
  signatureService: Context.Service.Shape<typeof Signature.Signature>,
): Effect.Effect<InstallationsCache, DomainProxyError> =>
  Effect.gen(function* () {
    const jwt = yield* signCurrentAppJwt(signatureService)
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
  installationId: number
  httpClient: HttpClient.HttpClient
  signatureService: Context.Service.Shape<typeof Signature.Signature>
}

const requestInstallationToken = ({
  apiBaseUrl,
  httpClient,
  installationId,
  signatureService,
}: RequestInstallationTokenInput): Effect.Effect<CachedToken, DomainProxyError> =>
  Effect.gen(function* () {
    const jwt = yield* signCurrentAppJwt(signatureService)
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

export interface GitHubAppClientOptions {
  apiBaseUrl?: string | undefined
  allowedOwners?: string[] | undefined
}

export const GitHubAppTokenProviderLive = (
  options?: GitHubAppClientOptions,
): Layer.Layer<GitHubAppTokenProvider, never, HttpClient.HttpClient | Signature.Signature> =>
  Layer.effect(
    GitHubAppTokenProvider,
    Effect.gen(function* () {
      const httpClient = yield* HttpClient.HttpClient
      const signatureService = yield* Signature.Signature
      const installationsRef = yield* SynchronizedRef.make<Option.Option<InstallationsCache>>(Option.none())
      const tokensRef = yield* SynchronizedRef.make<Record<string, CachedToken>>(Record.empty())
      const apiBaseUrl = options?.apiBaseUrl ?? 'https://api.github.com'
      const allowedOwners = options?.allowedOwners ?? defaultGitHubAllowedOwners

      const resolveInstallationId = (normalizedOwner: string): Effect.Effect<number, DomainProxyError> =>
        SynchronizedRef.modifyEffect(installationsRef, (current) =>
          Effect.gen(function* () {
            const nowMillis = yield* Clock.currentTimeMillis
            const isFresh =
              Option.isSome(current) && nowMillis - current.value.fetchedAtMillis < installationCacheTtlMillis
            if (isFresh) {
              const cached = Record.get(current.value.byOwner, normalizedOwner)
              if (Option.isSome(cached)) {
                return [cached.value, current] as const
              }
            }
            const refreshed = yield* fetchInstallationsByOwner(apiBaseUrl, httpClient, signatureService)
            const found = Record.get(refreshed.byOwner, normalizedOwner)
            if (Option.isNone(found)) {
              return yield* Effect.fail(
                makeDomainProxyError.ProxyForbidden({
                  reason: `GitHub App is not installed on allowed owner ${normalizedOwner}`,
                }),
              )
            }
            return [found.value, Option.some(refreshed)] as const
          }),
        )

      const getInstallationTokenForOwner = (owner: string): Effect.Effect<Redacted.Redacted, DomainProxyError> => {
        const normalizedOwner = String.toLowerCase(String.trim(owner))
        if (!isAllowedGitHubOwner(normalizedOwner, allowedOwners)) {
          return Effect.fail(
            makeDomainProxyError.ProxyForbidden({
              reason: `GitHub App token issuance is restricted to allowed owners (rejected: ${owner})`,
            }),
          )
        }
        return SynchronizedRef.modifyEffect(tokensRef, (currentMap) =>
          Effect.gen(function* () {
            const nowMillis = yield* Clock.currentTimeMillis
            const existing = Record.get(currentMap, normalizedOwner)
            if (Option.isSome(existing) && existing.value.expiresAtMillis - tokenRefreshMarginMillis > nowMillis) {
              return [existing.value.token, currentMap] as const
            }
            const installationId = yield* resolveInstallationId(normalizedOwner)
            const fresh = yield* requestInstallationToken({
              apiBaseUrl,
              httpClient,
              installationId,
              signatureService,
            })
            return [fresh.token, Record.set(currentMap, normalizedOwner, fresh)] as const
          }),
        )
      }

      return { getInstallationTokenForOwner }
    }),
  )

export const GitHubAppTokenProviderStatic = (
  token: string | Redacted.Redacted,
  allowedOwners: string[] = defaultGitHubAllowedOwners,
): Layer.Layer<GitHubAppTokenProvider> =>
  Layer.succeed(GitHubAppTokenProvider, {
    getInstallationTokenForOwner: (owner) =>
      isAllowedGitHubOwner(owner, allowedOwners)
        ? Effect.succeed(Predicate.isString(token) ? Redacted.make(token) : token)
        : Effect.fail(
            makeDomainProxyError.ProxyForbidden({
              reason: `GitHub App token issuance is restricted to allowed owners (rejected: ${owner})`,
            }),
          ),
  })
