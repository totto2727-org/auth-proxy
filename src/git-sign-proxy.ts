import { Context, Data, Effect, Match, Option, Predicate, Redacted, Result, Schema, Stream, String } from 'effect'
import type { Digest, Signature } from 'effect/crypto'
import { HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http'

import { decodeNonEmptySecret } from './config.ts'
import { concatByteArrays, parseGitSignPrivateKey } from './git-sign-key.ts'
import type { ParsedGitSignKey } from './git-sign-key.ts'
import {
  extractSignerEmail,
  isAllowedSignerEmail,
  maxGitSignPayloadBytes,
  parseAllowedEmails,
  parseGitSignPayload,
  validateGitSignNamespace,
} from './git-sign-payload.ts'
import type { GitSignPayload } from './git-sign-payload.ts'
import { signGitPayloadSshSig } from './git-sign-sshsig.ts'
import {
  httpStatusBadRequest,
  httpStatusForbidden,
  httpStatusMethodNotAllowed,
  httpStatusOk,
  httpStatusPayloadTooLarge,
} from './http-status.ts'
import { errorResponse, makeDomainProxyError } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'

export const gitSignGatewayHost = 'git-sign-api.totto2727.dev'

const minNonNegative = 0
const zeroBytes = 0
const plainTextContentType = 'text/plain; charset=utf-8'
const decimalIntegerPattern = /^\d+$/u

const decodeContentLength = Schema.decodeUnknownOption(Schema.NumberFromString.check(Schema.isInt()))

type BodyReadError = Data.TaggedEnum<{
  InvalidContentLength: {
    reason: string
  }
  PayloadTooLarge: {
    reason: string
  }
  StreamReadFailed: {
    reason: string
  }
}>

const makeBodyReadError = Data.taggedEnum<BodyReadError>()

interface ChunkAccumulator {
  chunks: Uint8Array[]
  totalBytes: number
}

export interface GitSignConfigEnv {
  GIT_SIGN_ALLOWED_EMAILS?: string | undefined
  GIT_SIGN_PRIVATE_KEY?: string | undefined
}

export interface GitSignConfigShape {
  allowedEmails: Effect.Effect<string[], DomainProxyError>
  privateKey: Effect.Effect<Redacted.Redacted, DomainProxyError>
}

export class GitSignConfig extends Context.Service<GitSignConfig, GitSignConfigShape>()('auth-proxy/GitSignConfig') {}

export const makeGitSignConfig = (env: GitSignConfigEnv): GitSignConfigShape => ({
  allowedEmails: parseAllowedEmails(env.GIT_SIGN_ALLOWED_EMAILS),
  privateKey: decodeNonEmptySecret(env.GIT_SIGN_PRIVATE_KEY, 'GIT_SIGN_PRIVATE_KEY'),
})

const plainTextResponse = (
  status: number,
  body: string,
  extraHeaders?: Record<string, string>,
): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.text(body, {
    contentType: plainTextContentType,
    headers: { 'cache-control': 'no-store', ...extraHeaders },
    status,
  })

const validateOptionalContentLength = (
  headerValue: string | undefined,
  maxBytes: number,
): Effect.Effect<void, BodyReadError> => {
  if (Predicate.isNullish(headerValue)) {
    return Effect.void
  }
  const trimmed = String.trim(headerValue)
  const parsed = decodeContentLength(trimmed)
  if (!decimalIntegerPattern.test(trimmed) || Option.isNone(parsed) || parsed.value < minNonNegative) {
    return Effect.fail(makeBodyReadError.InvalidContentLength({ reason: 'Invalid Content-Length header' }))
  }
  if (parsed.value > maxBytes) {
    return Effect.fail(makeBodyReadError.PayloadTooLarge({ reason: 'Request body exceeds maximum allowed size' }))
  }
  return Effect.void
}

const readBoundedRequestBytes = (
  request: HttpServerRequest.HttpServerRequest,
  maxBytes: number,
): Effect.Effect<Uint8Array, BodyReadError> =>
  Effect.gen(function* () {
    yield* validateOptionalContentLength(request.headers['content-length'], maxBytes)
    const collected = yield* request.stream.pipe(
      Stream.runFoldEffect(
        (): ChunkAccumulator => ({ chunks: [], totalBytes: zeroBytes }),
        (acc, chunk) => {
          const nextTotal = acc.totalBytes + chunk.byteLength
          if (nextTotal > maxBytes) {
            return Effect.fail(
              makeBodyReadError.PayloadTooLarge({ reason: 'Request body exceeds maximum allowed size' }),
            )
          }
          acc.chunks.push(chunk)
          return Effect.succeed({ chunks: acc.chunks, totalBytes: nextTotal })
        },
      ),
      Effect.mapError((error) =>
        Match.value(error).pipe(
          Match.tag('PayloadTooLarge', (payloadTooLarge) => payloadTooLarge),
          Match.orElse(() => makeBodyReadError.StreamReadFailed({ reason: 'Failed to read request body' })),
        ),
      ),
    )
    return concatByteArrays(collected.chunks)
  })

const mapBodyReadError = (error: BodyReadError): HttpServerResponse.HttpServerResponse =>
  Match.value(error).pipe(
    Match.tagsExhaustive({
      InvalidContentLength: ({ reason }) => errorResponse(httpStatusBadRequest, reason),
      PayloadTooLarge: ({ reason }) => errorResponse(httpStatusPayloadTooLarge, reason),
      StreamReadFailed: ({ reason }) => errorResponse(httpStatusBadRequest, reason),
    }),
  )

const loadParsedSigningKey: Effect.Effect<ParsedGitSignKey, DomainProxyError, GitSignConfig | Signature.Signature> =
  Effect.gen(function* () {
    const config = yield* GitSignConfig
    const secret = yield* config.privateKey
    return yield* parseGitSignPrivateKey(Redacted.value(secret)).pipe(
      Effect.tapError((error) =>
        Effect.logError('git-sign.key.invalid').pipe(Effect.annotateLogs({ code: error.code })),
      ),
      Effect.mapError(() =>
        makeDomainProxyError.ProxyConfigInvalid({ reason: 'Invalid GIT_SIGN_PRIVATE_KEY configuration' }),
      ),
    )
  })

interface ValidatedSignRequest {
  namespace: 'git'
  parsedPayload: GitSignPayload
}

const readAndValidateSignRequest = (
  request: HttpServerRequest.HttpServerRequest,
): Effect.Effect<Result.Result<ValidatedSignRequest, HttpServerResponse.HttpServerResponse>> =>
  Effect.result(
    Effect.gen(function* () {
      const namespace = yield* validateGitSignNamespace(request.headers['x-git-sign-namespace']).pipe(
        Effect.mapError((error) => errorResponse(httpStatusBadRequest, error.reason)),
      )
      const rawBytes = yield* readBoundedRequestBytes(request, maxGitSignPayloadBytes).pipe(
        Effect.mapError(mapBodyReadError),
      )
      const parsedPayload = yield* parseGitSignPayload(rawBytes).pipe(
        Effect.mapError((error) => errorResponse(httpStatusBadRequest, error.reason)),
      )
      return { namespace, parsedPayload }
    }),
  )

const handleSignRoute: Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  DomainProxyError,
  Digest.Digest | GitSignConfig | HttpServerRequest.HttpServerRequest | Signature.Signature
> = Effect.gen(function* () {
  const request = yield* HttpServerRequest.HttpServerRequest
  if (request.method !== 'POST') {
    return plainTextResponse(httpStatusMethodNotAllowed, 'Method not allowed', { allow: 'POST' })
  }
  const validated = yield* readAndValidateSignRequest(request)
  if (Result.isFailure(validated)) {
    return validated.failure
  }
  const { namespace, parsedPayload } = validated.success
  const config = yield* GitSignConfig
  const allowedEmails = yield* config.allowedEmails
  const signerEmail = extractSignerEmail(parsedPayload)
  if (!isAllowedSignerEmail(signerEmail, allowedEmails)) {
    return errorResponse(httpStatusForbidden, 'Signer email is not allowed')
  }
  const signingKey = yield* loadParsedSigningKey
  const signatureArmor = yield* signGitPayloadSshSig(signingKey, parsedPayload.rawBytes, namespace).pipe(
    Effect.tapError(() => Effect.logError('git-sign.signature.failed')),
    Effect.mapError(() => makeDomainProxyError.ProxyConfigInvalid({ reason: 'Failed to sign Git payload' })),
  )
  return plainTextResponse(httpStatusOk, signatureArmor)
})

const handlePublicKeyRoute: Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  DomainProxyError,
  GitSignConfig | HttpServerRequest.HttpServerRequest | Signature.Signature
> = Effect.gen(function* () {
  const request = yield* HttpServerRequest.HttpServerRequest
  if (request.method !== 'GET') {
    return plainTextResponse(httpStatusMethodNotAllowed, 'Method not allowed', { allow: 'GET' })
  }
  const signingKey = yield* loadParsedSigningKey
  return plainTextResponse(httpStatusOk, `${signingKey.publicKeyLine}\n`)
})

export const gitSignRoutes = [
  HttpRouter.route('*', '/sign', handleSignRoute),
  HttpRouter.route('*', '/public-key', handlePublicKeyRoute),
]
