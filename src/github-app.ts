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
import { Base64 } from 'effect/encoding'
import { HttpClient, HttpClientRequest } from 'effect/http'

import { defaultGitHubAllowedOwners, isAllowedGitHubOwner } from './github-owner.ts'
import { httpStatusMultipleChoices, httpStatusOk } from './http-status.ts'
import { makeDomainProxyError } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'
import { SecretStore } from './secrets.ts'

const jwtIssuedAtSkewSeconds = 60
const jwtLifetimeSeconds = 540
const tokenRefreshMarginMillis = 300_000
const installationCacheTtlMillis = 600_000
const millisPerSecond = 1000
const derShortLengthLimit = 128
const derOneByteLengthLimit = 256
const byteBase = 256
const derLongOneByteTag = 0x81
const derLongTwoByteTag = 0x82
const derSequenceTag = 0x30
const derOctetStringTag = 0x04
const zeroOffset = 0
const textEncoder = new TextEncoder()

// ASN.1 DER prefix for PKCS#8 PrivateKeyInfo version (0) + rsaEncryption OID (1.2.840.113549.1.1.1) + NULL.
const pkcs8RsaHeaderBase64 = 'AgEAMA0GCSqGSIb3DQEBAQUA'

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

const decodeInstallationTokenJson = Schema.decodeEffect(Schema.fromJsonString(InstallationTokenResponse))
const decodeInstallationsJson = Schema.decodeEffect(Schema.fromJsonString(InstallationsResponse))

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

const encodeDerLength = (length: number): number[] => {
  if (length < derShortLengthLimit) {
    return [length]
  }
  if (length < derOneByteLengthLimit) {
    return [derLongOneByteTag, length]
  }
  const highByte = Math.floor(length / byteBase) % byteBase
  const lowByte = length % byteBase
  return [derLongTwoByteTag, highByte, lowByte]
}

// GitHub Apps issue PKCS#1 ("BEGIN RSA PRIVATE KEY") PEM keys by default, while Web Crypto
// SubtleCrypto.importKey("pkcs8") requires a PKCS#8 PrivateKeyInfo wrapper around the RSA key.
const wrapPkcs1InPkcs8 = (pkcs1Der: Uint8Array): Effect.Effect<Uint8Array, DomainProxyError> => {
  const headerDecoded = Base64.decode(pkcs8RsaHeaderBase64)
  if (Result.isFailure(headerDecoded)) {
    return Effect.fail(
      makeDomainProxyError.GitHubAppAuthFailure({
        cause: headerDecoded.failure,
        message: 'Failed to decode PKCS#8 RSA header',
      }),
    )
  }
  const rsaHeaderBytes = headerDecoded.success
  const privateKeyOctetHeader: number[] = [derOctetStringTag, ...encodeDerLength(pkcs1Der.length)]
  const innerLength = rsaHeaderBytes.length + privateKeyOctetHeader.length + pkcs1Der.length
  const outerHeader: number[] = [derSequenceTag, ...encodeDerLength(innerLength)]
  const result = new Uint8Array(outerHeader.length + innerLength)
  result.set(outerHeader, zeroOffset)
  result.set(rsaHeaderBytes, outerHeader.length)
  result.set(privateKeyOctetHeader, outerHeader.length + rsaHeaderBytes.length)
  result.set(pkcs1Der, outerHeader.length + rsaHeaderBytes.length + privateKeyOctetHeader.length)
  return Effect.succeed(result)
}

const decodePemPrivateKey = (pem: string): Effect.Effect<Uint8Array, DomainProxyError> => {
  const normalized = String.replaceAll('\r', '')(String.trim(pem))
  const isPkcs1 = String.includes('BEGIN RSA PRIVATE KEY')(normalized)
  const isPkcs8 = String.includes('BEGIN PRIVATE KEY')(normalized)
  if (!isPkcs1 && !isPkcs8) {
    return Effect.fail(
      makeDomainProxyError.GitHubAppAuthFailure({
        cause: undefined,
        message: 'Unsupported GitHub App private key PEM format',
      }),
    )
  }
  const bodyLines = Array.filter(String.split('\n')(normalized), (line) => !String.startsWith('-----')(line))
  const base64Body = Array.join(bodyLines, '')
  const decoded = Base64.decode(base64Body)
  if (Result.isFailure(decoded)) {
    return Effect.fail(
      makeDomainProxyError.GitHubAppAuthFailure({
        cause: decoded.failure,
        message: 'Failed to decode GitHub App private key base64',
      }),
    )
  }
  return isPkcs1 ? wrapPkcs1InPkcs8(decoded.success) : Effect.succeed(decoded.success)
}

const encodeBase64Url = (input: string | Uint8Array): string => {
  const encoded = Base64.encode(input)
  return String.replaceAll('=', '')(String.replaceAll('/', '_')(String.replaceAll('+', '-')(encoded)))
}

const signRs256 = (pkcs8Bytes: Uint8Array, signingInput: string): Effect.Effect<Uint8Array, DomainProxyError> =>
  Effect.tryPromise({
    catch: (cause) => makeDomainProxyError.GitHubAppAuthFailure({ cause, message: 'Failed to sign GitHub App JWT' }),
    try: async () => {
      const keyBuffer = new Uint8Array(pkcs8Bytes).buffer
      // oxlint-disable-next-line rules/no-raw-crypto -- Web Crypto SubtleCrypto is required for RS256 JWT signing in Cloudflare Workers.
      const cryptoKey = await globalThis.crypto.subtle.importKey(
        'pkcs8',
        keyBuffer,
        { hash: 'SHA-256', name: 'RSASSA-PKCS1-v1_5' },
        false,
        ['sign'],
      )
      // oxlint-disable-next-line rules/no-raw-crypto -- Web Crypto SubtleCrypto is required for RS256 JWT signing in Cloudflare Workers.
      const signed = await globalThis.crypto.subtle.sign(
        'RSASSA-PKCS1-v1_5',
        cryptoKey,
        textEncoder.encode(signingInput),
      )
      return new Uint8Array(signed)
    },
  })

export const createGitHubAppJwt = (
  appId: string,
  privateKeyPem: string,
  nowMillis: number,
): Effect.Effect<string, DomainProxyError> =>
  Effect.gen(function* () {
    const pkcs8Bytes = yield* decodePemPrivateKey(privateKeyPem)
    const nowSeconds = Math.floor(nowMillis / millisPerSecond)
    const header = encodeBase64Url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }))
    const payload = encodeBase64Url(
      JSON.stringify({
        exp: nowSeconds + jwtLifetimeSeconds,
        iat: nowSeconds - jwtIssuedAtSkewSeconds,
        iss: appId,
      }),
    )
    const signingInput = `${header}.${payload}`
    const signature = yield* signRs256(pkcs8Bytes, signingInput)
    return `${signingInput}.${encodeBase64Url(signature)}`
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
  secrets: Context.Service.Shape<typeof SecretStore>,
): Effect.Effect<string, DomainProxyError> =>
  Effect.gen(function* () {
    const [appId, privateKey] = yield* Effect.all([
      secrets.get('GITHUB_APP_ID'),
      secrets.get('GITHUB_APP_PRIVATE_KEY'),
    ]).pipe(
      Effect.mapError((cause) =>
        makeDomainProxyError.GitHubAppAuthFailure({
          cause,
          message: `Missing GitHub App secret: ${cause.name}`,
        }),
      ),
    )
    const nowMillis = yield* Clock.currentTimeMillis
    return yield* createGitHubAppJwt(Redacted.value(appId), Redacted.value(privateKey), nowMillis)
  })

const githubAppHeaders = (jwt: string): Record<string, string> => ({
  accept: 'application/vnd.github+json',
  authorization: `Bearer ${jwt}`,
  'user-agent': 'totto2727-auth-proxy',
  'x-github-api-version': '2022-11-28',
})

const fetchInstallationsByOwner = (
  apiBaseUrl: string,
  secrets: Context.Service.Shape<typeof SecretStore>,
  httpClient: HttpClient.HttpClient,
): Effect.Effect<InstallationsCache, DomainProxyError> =>
  Effect.gen(function* () {
    const jwt = yield* signCurrentAppJwt(secrets)
    const request = HttpClientRequest.get(`${apiBaseUrl}/app/installations?per_page=100`).pipe(
      HttpClientRequest.setHeaders(githubAppHeaders(jwt)),
    )
    const response = yield* httpClient.execute(request).pipe(
      Effect.mapError((cause) =>
        makeDomainProxyError.GitHubAppAuthFailure({
          cause,
          message: 'Failed to list GitHub App installations',
        }),
      ),
    )
    if (response.status < httpStatusOk || response.status >= httpStatusMultipleChoices) {
      return yield* Effect.fail(
        makeDomainProxyError.GitHubAppAuthFailure({
          cause: undefined,
          message: `GitHub App installations endpoint returned HTTP ${response.status}`,
        }),
      )
    }
    const text = yield* response.text.pipe(
      Effect.mapError((cause) =>
        makeDomainProxyError.GitHubAppAuthFailure({
          cause,
          message: 'Failed to read GitHub App installations response body',
        }),
      ),
    )
    const decoded = yield* decodeInstallationsJson(text).pipe(
      Effect.mapError((cause) =>
        makeDomainProxyError.GitHubAppAuthFailure({
          cause,
          message: 'Invalid GitHub App installations payload',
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
  secrets: Context.Service.Shape<typeof SecretStore>
  httpClient: HttpClient.HttpClient
}

const requestInstallationToken = ({
  apiBaseUrl,
  httpClient,
  installationId,
  secrets,
}: RequestInstallationTokenInput): Effect.Effect<CachedToken, DomainProxyError> =>
  Effect.gen(function* () {
    const jwt = yield* signCurrentAppJwt(secrets)
    const endpoint = `${apiBaseUrl}/app/installations/${installationId}/access_tokens`
    const request = HttpClientRequest.post(endpoint).pipe(HttpClientRequest.setHeaders(githubAppHeaders(jwt)))
    const response = yield* httpClient.execute(request).pipe(
      Effect.mapError((cause) =>
        makeDomainProxyError.GitHubAppAuthFailure({
          cause,
          message: 'Failed to request GitHub App installation token',
        }),
      ),
    )
    if (response.status < httpStatusOk || response.status >= httpStatusMultipleChoices) {
      return yield* Effect.fail(
        makeDomainProxyError.GitHubAppAuthFailure({
          cause: undefined,
          message: `GitHub App installation token endpoint returned HTTP ${response.status}`,
        }),
      )
    }
    const text = yield* response.text.pipe(
      Effect.mapError((cause) =>
        makeDomainProxyError.GitHubAppAuthFailure({
          cause,
          message: 'Failed to read GitHub App installation token response body',
        }),
      ),
    )
    const decoded = yield* decodeInstallationTokenJson(text).pipe(
      Effect.mapError((cause) =>
        makeDomainProxyError.GitHubAppAuthFailure({
          cause,
          message: 'Invalid GitHub App installation token payload',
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
): Layer.Layer<GitHubAppTokenProvider, never, SecretStore | HttpClient.HttpClient> =>
  Layer.effect(
    GitHubAppTokenProvider,
    Effect.gen(function* () {
      const secrets = yield* SecretStore
      const httpClient = yield* HttpClient.HttpClient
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
            const refreshed = yield* fetchInstallationsByOwner(apiBaseUrl, secrets, httpClient)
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
            const fresh = yield* requestInstallationToken({ apiBaseUrl, httpClient, installationId, secrets })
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
