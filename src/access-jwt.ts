import {
  Array,
  Clock,
  Context,
  Data,
  Effect,
  Layer,
  Option,
  Predicate,
  Record,
  Result,
  Schema,
  String,
  SynchronizedRef,
} from 'effect'
import { KeyFormat, Signature } from 'effect/crypto'
import { Base64Url } from 'effect/encoding'
import { HttpClient, HttpClientRequest, HttpClientResponse, HttpMiddleware, HttpServerRequest } from 'effect/http'
import type { HttpServerResponse } from 'effect/http'

import { NixCacheAccessConfig } from './nix-cache-access-config.ts'
import type { NixCacheAccessTarget, ValidatedAccessConfig } from './nix-cache-access-config.ts'
import { makeDomainProxyError } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'

const jwtSegmentCount = 3
const jwtHeaderIndex = 0
const jwtPayloadIndex = 1
const jwtSignatureIndex = 2
const emptyByteLength = 0
const millisPerSecond = 1000
const jwksCacheTtlMillis = 300_000
const textEncoder = new TextEncoder()

export type FetchPrincipal = Data.TaggedEnum<{
  CloudflareAccessServiceToken: {
    commonName: string
    issuer: string
  }
}>

export const makeFetchPrincipal = Data.taggedEnum<FetchPrincipal>()

export interface NixCacheFetchAuthShape {
  verifyAuthenticated: (
    target: NixCacheAccessTarget,
  ) => Effect.Effect<FetchPrincipal, DomainProxyError, HttpServerRequest.HttpServerRequest | NixCacheAccessConfig>
}

export class NixCacheFetchAuth extends Context.Service<NixCacheFetchAuth, NixCacheFetchAuthShape>()(
  'auth-proxy/NixCacheFetchAuth',
) {}

export const nixCacheFetchAuthDeny: NixCacheFetchAuthShape = {
  verifyAuthenticated: () =>
    Effect.fail(
      makeDomainProxyError.ProxyForbidden({
        reason: 'Direct fetch endpoint requires Cloudflare Access authentication',
      }),
    ),
}

export const NixCacheFetchAuthDeny: Layer.Layer<NixCacheFetchAuth> = Layer.succeed(
  NixCacheFetchAuth,
  nixCacheFetchAuthDeny,
)

const NonEmptyTrimmedString = Schema.Trim.pipe(Schema.decodeTo(Schema.NonEmptyString))

const AccessJwtHeaderSchema = Schema.Struct({
  alg: Schema.Literal('RS256'),
  kid: NonEmptyTrimmedString,
})

const AccessJwtPayloadSchema = Schema.Struct({
  aud: Schema.Union([Schema.String, Schema.Array(Schema.String)]),
  common_name: NonEmptyTrimmedString,
  exp: Schema.Finite,
  iss: Schema.String,
  nbf: Schema.optional(Schema.Finite),
  type: Schema.Literal('app'),
})

const JwksKeySchema = Schema.Struct({
  alg: Schema.optional(Schema.String),
  e: Schema.optional(Schema.String),
  kid: Schema.optional(Schema.String),
  kty: Schema.String,
  n: Schema.optional(Schema.String),
})

const JwksResponseSchema = Schema.Struct({
  keys: Schema.Array(JwksKeySchema),
})

type AccessJwtHeader = typeof AccessJwtHeaderSchema.Type
type AccessJwtPayload = typeof AccessJwtPayloadSchema.Type
type JwksKey = typeof JwksKeySchema.Type

interface RsaVerificationKey {
  e: string
  kid: string
  n: string
}

interface CachedJwks {
  fetchedAtMillis: number
  keys: RsaVerificationKey[]
}

const decodeAccessJwtHeader = Schema.decodeEffect(Schema.fromJsonString(AccessJwtHeaderSchema))
const decodeAccessJwtPayload = Schema.decodeEffect(Schema.fromJsonString(AccessJwtPayloadSchema))
const decodeJwksResponse = HttpClientResponse.schemaBodyJson(JwksResponseSchema)

const forbidden = (reason: string): DomainProxyError => makeDomainProxyError.ProxyForbidden({ reason })

interface ParsedAccessJwt {
  header: AccessJwtHeader
  payload: AccessJwtPayload
  signatureBytes: Uint8Array
  signingInput: string
}

const parseAccessJwt = (rawToken: string): Effect.Effect<ParsedAccessJwt, DomainProxyError> =>
  Effect.gen(function* () {
    const segments = String.split('.')(String.trim(rawToken))
    if (segments.length !== jwtSegmentCount) {
      return yield* Effect.fail(forbidden('Malformed Cloudflare Access JWT'))
    }
    const headerSegment = Option.getOrElse(Array.get(segments, jwtHeaderIndex), () => '')
    const payloadSegment = Option.getOrElse(Array.get(segments, jwtPayloadIndex), () => '')
    const signatureSegment = Option.getOrElse(Array.get(segments, jwtSignatureIndex), () => '')
    if (String.isEmpty(headerSegment) || String.isEmpty(payloadSegment) || String.isEmpty(signatureSegment)) {
      return yield* Effect.fail(forbidden('Malformed Cloudflare Access JWT'))
    }
    const headerJson = Base64Url.decodeString(headerSegment)
    const payloadJson = Base64Url.decodeString(payloadSegment)
    const signatureDecoded = Base64Url.decode(signatureSegment)
    if (Result.isFailure(headerJson) || Result.isFailure(payloadJson) || Result.isFailure(signatureDecoded)) {
      return yield* Effect.fail(forbidden('Malformed Cloudflare Access JWT encoding'))
    }
    if (signatureDecoded.success.byteLength === emptyByteLength) {
      return yield* Effect.fail(forbidden('Empty Cloudflare Access JWT signature'))
    }
    const header = yield* decodeAccessJwtHeader(headerJson.success).pipe(
      Effect.mapError(() => forbidden('Invalid Cloudflare Access JWT header')),
    )
    const payload = yield* decodeAccessJwtPayload(payloadJson.success).pipe(
      Effect.mapError(() => forbidden('Invalid Cloudflare Access JWT claims')),
    )
    return {
      header,
      payload,
      signatureBytes: signatureDecoded.success,
      signingInput: `${headerSegment}.${payloadSegment}`,
    }
  })

const audMatches = (audClaim: AccessJwtPayload['aud'], expectedAud: string): boolean =>
  Predicate.isString(audClaim) ? audClaim === expectedAud : Array.contains(audClaim, expectedAud)

const validateJwtClaims = (
  payload: AccessJwtPayload,
  config: ValidatedAccessConfig,
  nowSeconds: number,
): Effect.Effect<void, DomainProxyError> => {
  const expectedIssuer = `https://${config.teamDomain}`
  if (payload.iss !== expectedIssuer) {
    return Effect.fail(forbidden('Cloudflare Access JWT issuer mismatch'))
  }
  if (!audMatches(payload.aud, config.aud)) {
    return Effect.fail(forbidden('Cloudflare Access JWT audience mismatch'))
  }
  if (payload.exp <= nowSeconds) {
    return Effect.fail(forbidden('Cloudflare Access JWT has expired'))
  }
  if (Predicate.isNotNullish(payload.nbf) && payload.nbf > nowSeconds) {
    return Effect.fail(forbidden('Cloudflare Access JWT is not yet valid'))
  }
  return Effect.void
}

const toRsaVerificationKey = (key: JwksKey): Option.Option<RsaVerificationKey> => {
  if (key.kty !== 'RSA') {
    return Option.none()
  }
  if (Predicate.isNotNullish(key.alg) && key.alg !== 'RS256') {
    return Option.none()
  }
  if (
    Predicate.isNullish(key.kid) ||
    Predicate.isNullish(key.n) ||
    Predicate.isNullish(key.e) ||
    String.isEmpty(String.trim(key.kid)) ||
    String.isEmpty(String.trim(key.n)) ||
    String.isEmpty(String.trim(key.e))
  ) {
    return Option.none()
  }
  return Option.some({ e: key.e, kid: key.kid, n: key.n })
}

const findKeyByKid = (keys: RsaVerificationKey[], kid: string): Option.Option<RsaVerificationKey> =>
  Array.findFirst(keys, (entry) => entry.kid === kid)

const fetchTeamJwks = (
  httpClient: HttpClient.HttpClient,
  teamDomain: string,
  nowMillis: number,
): Effect.Effect<CachedJwks, DomainProxyError> =>
  Effect.gen(function* () {
    const request = HttpClientRequest.get(`https://${teamDomain}/cdn-cgi/access/certs`).pipe(
      HttpClientRequest.setHeader('accept', 'application/json'),
    )
    const decoded = yield* httpClient.execute(request).pipe(
      Effect.flatMap(HttpClientResponse.filterStatusOk),
      Effect.flatMap(decodeJwksResponse),
      Effect.tapError(() =>
        Effect.logWarning('nix-cache.access-jwks.fetch-failed').pipe(Effect.annotateLogs({ teamDomain })),
      ),
      Effect.mapError(() => forbidden('Failed to fetch Cloudflare Access signing keys')),
    )
    const keys = Array.filterMap(decoded.keys, (key) =>
      Option.match(toRsaVerificationKey(key), {
        onNone: () => Result.failVoid,
        onSome: Result.succeed,
      }),
    )
    return { fetchedAtMillis: nowMillis, keys }
  })

interface VerifyRs256SignatureInput {
  key: RsaVerificationKey
  signatureBytes: Uint8Array
  signatureService: Context.Service.Shape<typeof Signature.Signature>
  signingInput: string
}

const verifyRs256Signature = ({
  key,
  signatureBytes,
  signatureService,
  signingInput,
}: VerifyRs256SignatureInput): Effect.Effect<boolean, DomainProxyError> =>
  Effect.gen(function* () {
    const publicKey = yield* KeyFormat.decodePublic(KeyFormat.jwk, Signature.rsaPkcs1v15Sha256, {
      e: key.e,
      kty: 'RSA',
      n: key.n,
    }).pipe(Effect.mapError(() => forbidden('Failed to import Cloudflare Access JWK')))
    return yield* signatureService
      .verify(publicKey, signatureBytes, textEncoder.encode(signingInput))
      .pipe(Effect.mapError(() => forbidden('Failed to verify Cloudflare Access JWT signature')))
  })

interface ResolveVerificationKeyInput {
  cacheRef: SynchronizedRef.SynchronizedRef<Record<string, CachedJwks>>
  httpClient: HttpClient.HttpClient
  kid: string
  nowMillis: number
  teamDomain: string
}

const resolveVerificationKey = ({
  cacheRef,
  httpClient,
  kid,
  nowMillis,
  teamDomain,
}: ResolveVerificationKeyInput): Effect.Effect<RsaVerificationKey, DomainProxyError> =>
  SynchronizedRef.modifyEffect(cacheRef, (cache) =>
    Effect.gen(function* () {
      const existing = Record.get(cache, teamDomain)
      const isFresh =
        Option.isSome(existing) &&
        nowMillis >= existing.value.fetchedAtMillis &&
        nowMillis - existing.value.fetchedAtMillis < jwksCacheTtlMillis

      if (isFresh) {
        const cachedMatch = findKeyByKid(existing.value.keys, kid)
        if (Option.isSome(cachedMatch)) {
          return [cachedMatch.value, cache] as const
        }
      }

      const refreshed = yield* fetchTeamJwks(httpClient, teamDomain, nowMillis)
      const updatedCache = Record.set(cache, teamDomain, refreshed)
      const refreshedMatch = findKeyByKid(refreshed.keys, kid)
      if (Option.isNone(refreshedMatch)) {
        return yield* Effect.fail(forbidden('Cloudflare Access JWT signing key not found'))
      }
      return [refreshedMatch.value, updatedCache] as const
    }),
  )

export const NixCacheFetchAuthLive: Layer.Layer<NixCacheFetchAuth, never, HttpClient.HttpClient | Signature.Signature> =
  Layer.effect(
    NixCacheFetchAuth,
    Effect.gen(function* () {
      const httpClient = yield* HttpClient.HttpClient
      const signatureService = yield* Signature.Signature
      const jwksCacheRef = yield* SynchronizedRef.make(Record.empty<string, CachedJwks>())

      return {
        verifyAuthenticated: (target) =>
          Effect.gen(function* () {
            const accessConfig = yield* NixCacheAccessConfig
            const validatedConfig = yield* accessConfig.configFor(target)
            const request = yield* HttpServerRequest.HttpServerRequest
            const rawJwt = request.headers['cf-access-jwt-assertion']
            if (Predicate.isNullish(rawJwt) || String.isEmpty(String.trim(rawJwt))) {
              return yield* Effect.fail(forbidden('Missing Cf-Access-Jwt-Assertion header'))
            }
            const parsedJwt = yield* parseAccessJwt(rawJwt)
            const nowMillis = yield* Clock.currentTimeMillis
            const nowSeconds = Math.floor(nowMillis / millisPerSecond)
            yield* validateJwtClaims(parsedJwt.payload, validatedConfig, nowSeconds)
            const verificationKey = yield* resolveVerificationKey({
              cacheRef: jwksCacheRef,
              httpClient,
              kid: parsedJwt.header.kid,
              nowMillis,
              teamDomain: validatedConfig.teamDomain,
            })
            const verified = yield* verifyRs256Signature({
              key: verificationKey,
              signatureBytes: parsedJwt.signatureBytes,
              signatureService,
              signingInput: parsedJwt.signingInput,
            })
            if (!verified) {
              return yield* Effect.fail(forbidden('Invalid Cloudflare Access JWT signature'))
            }
            return makeFetchPrincipal.CloudflareAccessServiceToken({
              commonName: parsedJwt.payload.common_name,
              issuer: parsedJwt.payload.iss,
            })
          }),
      }
    }),
  )

export const requireNixCacheFetchAuthMiddleware = (
  target: NixCacheAccessTarget,
): (<E, R>(
  app: Effect.Effect<HttpServerResponse.HttpServerResponse, E, R | HttpServerRequest.HttpServerRequest>,
) => Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  E | DomainProxyError,
  R | NixCacheFetchAuth | NixCacheAccessConfig | HttpServerRequest.HttpServerRequest
>) =>
  HttpMiddleware.make((app) =>
    Effect.gen(function* () {
      const fetchAuth = yield* NixCacheFetchAuth
      yield* fetchAuth.verifyAuthenticated(target)
      return yield* app
    }),
  )
