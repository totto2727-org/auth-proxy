import { Array, Data, Effect, Match, Option, Predicate, Redacted, Schema, String } from 'effect'
import type { Signature } from 'effect/crypto'
import { Headers, HttpRouter, HttpServerRequest, HttpServerResponse } from 'effect/http'

import {
  httpStatusBadGateway,
  httpStatusBadRequest,
  httpStatusForbidden,
  httpStatusInternalServerError,
  httpStatusMethodNotAllowed,
  httpStatusNotFound,
  httpStatusNotModified,
  httpStatusOk,
  httpStatusPartialContent,
  httpStatusPayloadTooLarge,
  httpStatusPreconditionFailed,
  httpStatusRangeNotSatisfiable,
  httpStatusServiceUnavailable,
} from './http-status.ts'
import { NixCacheBindings } from './nix-cache-bindings.ts'
import type { NixCacheGetOptions, NixCacheObjectMetadata } from './nix-cache-bindings.ts'
import { parseAndSignNarinfo, parseAndValidateNixCacheInfo, resolveNixCacheObjectTarget } from './nix-cache-format.ts'
import type { NixCacheObjectTarget } from './nix-cache-format.ts'
import { dateAtLeast, dateBefore, httpDate, matchesEtag, parseRange } from './nix-cache-http.ts'
import type { ByteRange } from './nix-cache-http.ts'
import { parseNixSigningKey } from './nix-cache-signing.ts'
import { extractStreamingNarBody, putNarWithFixedLength, readBoundedStreamBytes } from './nix-cache-upload.ts'
import { errorResponse, resolveTargetUrl, routesForMethods } from './proxy.ts'

const bytesPerKilobyte = 1024
const bytesPerMegabyte = bytesPerKilobyte * bytesPerKilobyte
const maxNarUploadMegabytes = 100
export const maxNarUploadBytes = maxNarUploadMegabytes * bytesPerMegabyte
const maxMetadataBytes = bytesPerMegabyte

const secondsPerMinute = 60
const minutesPerHour = 60
const hoursPerDay = 24
const daysPerYear = 365
const narinfoTtlMinutes = 5

const cacheInfoTtlSeconds = secondsPerMinute
const narinfoTtlSeconds = narinfoTtlMinutes * secondsPerMinute
const narTtlSeconds = daysPerYear * hoursPerDay * minutesPerHour * secondsPerMinute

const minNonNegative = 0
const zeroBytes = 0
const rangeEndAdjustment = 1

const decimalIntegerPattern = /^\d+$/u
const decodeContentLength = Schema.decodeUnknownOption(Schema.NumberFromString.check(Schema.isInt()))
const textEncoder = new TextEncoder()

type NixCacheProxyError = Data.TaggedEnum<{
  R2StorageFailure: {
    operation: string
    cause: unknown
  }
  HttpReply: {
    response: HttpServerResponse.HttpServerResponse
  }
}>

const makeNixCacheProxyError = Data.taggedEnum<NixCacheProxyError>()

interface ReadPlan {
  expectedEtag: Option.Option<string>
  headers: Record<string, string>
  range: Option.Option<ByteRange>
}

type ReadPreparation = Data.TaggedEnum<{
  Read: {
    plan: ReadPlan
  }
  Reply: {
    response: HttpServerResponse.HttpServerResponse
  }
}>

const makeReadPreparation = Data.taggedEnum<ReadPreparation>()

const contentTypeForTarget = (target: NixCacheObjectTarget): string =>
  Match.value(target).pipe(
    Match.tagsExhaustive({
      CacheInfo: () => 'text/x-nix-cache-info',
      Nar: () => 'application/octet-stream',
      NarInfo: () => 'text/x-nix-narinfo',
    }),
  )

const cacheControlDirectiveForTarget = (target: NixCacheObjectTarget): string =>
  Match.value(target).pipe(
    Match.tagsExhaustive({
      CacheInfo: () => `max-age=${cacheInfoTtlSeconds}`,
      Nar: () => `max-age=${narTtlSeconds}, immutable`,
      NarInfo: () => `max-age=${narinfoTtlSeconds}`,
    }),
  )

const internalCacheControl = (target: NixCacheObjectTarget): string =>
  `public, ${cacheControlDirectiveForTarget(target)}`

const clientCacheControl = (target: NixCacheObjectTarget): string =>
  `private, ${cacheControlDirectiveForTarget(target)}`

const emptyReply = (status: number, headers?: Record<string, string>): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.empty({
    headers: { 'cache-control': 'private, no-store', ...headers },
    status,
  })

const finalizeClientReadResponse = (
  response: HttpServerResponse.HttpServerResponse,
  target: NixCacheObjectTarget,
  method: string,
): HttpServerResponse.HttpServerResponse => {
  const updatedHeaders = Headers.set(response.headers, 'cache-control', clientCacheControl(target))
  return method === 'HEAD'
    ? HttpServerResponse.empty({
        headers: updatedHeaders,
        status: response.status,
      })
    : HttpServerResponse.setHeaders(response, updatedHeaders)
}

interface EvaluateConditionalsInput {
  metadata: NixCacheObjectMetadata
  request: HttpServerRequest.HttpServerRequest
  validators: Record<string, string>
}

const evaluateConditionals = ({
  metadata,
  request,
  validators,
}: EvaluateConditionalsInput): Option.Option<HttpServerResponse.HttpServerResponse> => {
  const { uploaded } = metadata
  const ifMatch = request.headers['if-match']
  if (Predicate.isNotNullish(ifMatch) && !matchesEtag(ifMatch, metadata.httpEtag)) {
    return Option.some(emptyReply(httpStatusPreconditionFailed))
  }
  const ifUnmodifiedSince = request.headers['if-unmodified-since']
  if (
    Predicate.isNullish(ifMatch) &&
    Predicate.isNotNullish(ifUnmodifiedSince) &&
    dateBefore(ifUnmodifiedSince, uploaded)
  ) {
    return Option.some(emptyReply(httpStatusPreconditionFailed))
  }
  const ifNoneMatch = request.headers['if-none-match']
  const ifModifiedSince = request.headers['if-modified-since']
  const notModified = Predicate.isNotNullish(ifNoneMatch)
    ? matchesEtag(ifNoneMatch, metadata.httpEtag, true)
    : Predicate.isNotNullish(ifModifiedSince) && dateAtLeast(ifModifiedSince, uploaded)
  return notModified ? Option.some(emptyReply(httpStatusNotModified, validators)) : Option.none()
}

interface BuildRangePlanInput {
  metadata: NixCacheObjectMetadata
  rangeHeader: string | undefined
  request: HttpServerRequest.HttpServerRequest
  validators: Record<string, string>
}

const buildRangePlan = ({ metadata, rangeHeader, request, validators }: BuildRangePlanInput): ReadPreparation => {
  const { uploaded } = metadata
  const ifRange = request.headers['if-range']
  const rangeMatches = Predicate.isNullish(ifRange) || ifRange === metadata.httpEtag || dateAtLeast(ifRange, uploaded)
  if (Predicate.isNullish(rangeHeader) || !rangeMatches) {
    return makeReadPreparation.Read({
      plan: { expectedEtag: Option.some(metadata.etag), headers: validators, range: Option.none() },
    })
  }
  const range = parseRange(rangeHeader, metadata.size)
  if (Option.isNone(range)) {
    return makeReadPreparation.Reply({
      response: emptyReply(httpStatusRangeNotSatisfiable, {
        'content-range': `bytes */${metadata.size}`,
      }),
    })
  }
  const rangeEnd = range.value.offset + range.value.length - rangeEndAdjustment
  return makeReadPreparation.Read({
    plan: {
      expectedEtag: Option.some(metadata.etag),
      headers: { ...validators, 'content-range': `bytes ${range.value.offset}-${rangeEnd}/${metadata.size}` },
      range,
    },
  })
}

interface PrepareReadInput {
  conditional: boolean
  rangeHeader: string | undefined
  request: HttpServerRequest.HttpServerRequest
  target: NixCacheObjectTarget
}

const prepareRead = ({
  conditional,
  rangeHeader,
  request,
  target,
}: PrepareReadInput): Effect.Effect<ReadPreparation, NixCacheProxyError, NixCacheBindings> =>
  Effect.gen(function* () {
    const { bucket } = yield* NixCacheBindings
    const baseHeaders = { 'accept-ranges': 'bytes' }
    if (request.method !== 'HEAD' && !conditional && Predicate.isNullish(rangeHeader)) {
      return makeReadPreparation.Read({
        plan: { expectedEtag: Option.none(), headers: baseHeaders, range: Option.none() },
      })
    }
    const metadata = yield* Effect.tryPromise({
      catch: (cause) => makeNixCacheProxyError.R2StorageFailure({ cause, operation: 'head' }),
      try: async () => bucket.head(target.key),
    })
    if (Predicate.isNullish(metadata)) {
      return makeReadPreparation.Reply({ response: emptyReply(httpStatusNotFound) })
    }
    const validators = {
      ...baseHeaders,
      etag: metadata.httpEtag,
      'last-modified': httpDate(metadata.uploaded),
    }
    const conditionalReply = evaluateConditionals({ metadata, request, validators })
    if (Option.isSome(conditionalReply)) {
      return makeReadPreparation.Reply({ response: conditionalReply.value })
    }
    if (request.method === 'HEAD') {
      return makeReadPreparation.Reply({
        response: emptyReply(httpStatusOk, {
          ...validators,
          'cache-control': clientCacheControl(target),
          'content-length': `${metadata.size}`,
          'content-type': contentTypeForTarget(target),
        }),
      })
    }
    return buildRangePlan({ metadata, rangeHeader, request, validators })
  })

interface ReadFromBucketInput {
  cacheKey: string
  conditional: boolean
  rangeHeader: string | undefined
  request: HttpServerRequest.HttpServerRequest
  target: NixCacheObjectTarget
}

const buildR2GetOptions = (plan: ReadPlan): NixCacheGetOptions | undefined => {
  const onlyIf = Option.isSome(plan.expectedEtag) ? { etagMatches: plan.expectedEtag.value } : undefined
  const range = Option.getOrUndefined(plan.range)
  if (Predicate.isNullish(onlyIf) && Predicate.isNullish(range)) {
    return undefined
  }
  return { onlyIf, range }
}

const executeReadPlan = (
  input: ReadFromBucketInput,
  plan: ReadPlan,
): Effect.Effect<Option.Option<HttpServerResponse.HttpServerResponse>, NixCacheProxyError, NixCacheBindings> =>
  Effect.gen(function* () {
    const { bucket, responseCache } = yield* NixCacheBindings
    const getOptions = buildR2GetOptions(plan)
    const object = yield* Effect.tryPromise({
      catch: (cause) => makeNixCacheProxyError.R2StorageFailure({ cause, operation: 'get' }),
      try: async () => bucket.get(input.target.key, getOptions),
    })
    if (Predicate.isNullish(object)) {
      return Option.some(emptyReply(httpStatusNotFound))
    }
    if (!('body' in object)) {
      return Option.none()
    }
    const contentLength = Option.match(plan.range, {
      onNone: () => object.size,
      onSome: (range) => range.length,
    })
    const contentType = contentTypeForTarget(input.target)
    const rawResponse = HttpServerResponse.raw(object.body, {
      contentLength,
      contentType,
      headers: {
        ...plan.headers,
        'cache-control': internalCacheControl(input.target),
        'content-length': `${contentLength}`,
        'content-type': contentType,
        etag: object.httpEtag,
        'last-modified': httpDate(object.uploaded),
      },
      status: Option.isSome(plan.range) ? httpStatusPartialContent : httpStatusOk,
    })
    const shouldCache = !input.conditional && Predicate.isNullish(input.rangeHeader) && input.request.method === 'GET'
    const cachedResponse = shouldCache ? yield* responseCache.put(input.cacheKey, rawResponse) : rawResponse
    return Option.some(finalizeClientReadResponse(cachedResponse, input.target, input.request.method))
  })

const readFromBucketOnce = (
  input: ReadFromBucketInput,
): Effect.Effect<Option.Option<HttpServerResponse.HttpServerResponse>, NixCacheProxyError, NixCacheBindings> =>
  prepareRead(input).pipe(
    Effect.flatMap((prepared) =>
      Match.value(prepared).pipe(
        Match.tagsExhaustive({
          Read: ({ plan }) => executeReadPlan(input, plan),
          Reply: ({ response }) => Effect.succeed(Option.some(response)),
        }),
      ),
    ),
  )

// A HEAD/GET concurrent overwrite must not mix old validators with new bytes; retry once, then fail closed.
const readFromBucket = (
  input: ReadFromBucketInput,
): Effect.Effect<HttpServerResponse.HttpServerResponse, NixCacheProxyError, NixCacheBindings> =>
  Effect.gen(function* () {
    const first = yield* readFromBucketOnce(input)
    if (Option.isSome(first)) {
      return first.value
    }
    const second = yield* readFromBucketOnce(input)
    return Option.getOrElse(second, () => emptyReply(httpStatusServiceUnavailable))
  })

const httpReply = (status: number, message: string): NixCacheProxyError =>
  makeNixCacheProxyError.HttpReply({ response: errorResponse(status, message) })

const failWithReply = (status: number, message: string): Effect.Effect<never, NixCacheProxyError> =>
  Effect.fail(httpReply(status, message))

const parseOptionalContentLength = (
  headerValue: string | undefined,
  maxBytes: number,
): Effect.Effect<Option.Option<number>, NixCacheProxyError> => {
  if (Predicate.isNullish(headerValue)) {
    return Effect.succeed(Option.none())
  }
  const trimmed = String.trim(headerValue)
  const parsed = decodeContentLength(trimmed)
  if (!decimalIntegerPattern.test(trimmed) || Option.isNone(parsed) || parsed.value < minNonNegative) {
    return failWithReply(httpStatusBadRequest, 'Invalid Content-Length header')
  }
  if (parsed.value > maxBytes) {
    return failWithReply(httpStatusPayloadTooLarge, 'Request body exceeds maximum allowed size')
  }
  return Effect.succeed(Option.some(parsed.value))
}

const putToBucket = (
  key: string,
  value: ReadableStream | Uint8Array | string,
  contentType: string,
): Effect.Effect<void, NixCacheProxyError, NixCacheBindings> =>
  Effect.gen(function* () {
    const { bucket } = yield* NixCacheBindings
    yield* Effect.tryPromise({
      catch: (cause) => makeNixCacheProxyError.R2StorageFailure({ cause, operation: 'put' }),
      try: async () => bucket.put(key, value, { httpMetadata: { contentType } }),
    })
  })

const readMetadataBodyText = (
  request: HttpServerRequest.HttpServerRequest,
): Effect.Effect<string, NixCacheProxyError> =>
  Effect.gen(function* () {
    yield* parseOptionalContentLength(request.headers['content-length'], maxMetadataBytes)
    const text = yield* request.text.pipe(
      Effect.mapError(() => httpReply(httpStatusBadRequest, 'Failed to read request body')),
    )
    if (textEncoder.encode(text).byteLength > maxMetadataBytes) {
      return yield* failWithReply(httpStatusPayloadTooLarge, 'Metadata body exceeds maximum allowed size')
    }
    return text
  })

const putNarBufferedFallback = (
  bodyStream: ReadableStream<Uint8Array>,
  target: NixCacheObjectTarget,
): Effect.Effect<void, NixCacheProxyError, NixCacheBindings> =>
  Effect.gen(function* () {
    const maybeBytes = yield* Effect.tryPromise({
      catch: () => httpReply(httpStatusBadRequest, 'Failed to read NAR request body'),
      try: async () => readBoundedStreamBytes(bodyStream, maxNarUploadBytes),
    })
    yield* Option.isNone(maybeBytes)
      ? failWithReply(httpStatusPayloadTooLarge, 'Request body exceeds maximum allowed size')
      : putToBucket(target.key, maybeBytes.value, contentTypeForTarget(target))
  })

const putOkResponse = (): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.empty({ headers: { 'cache-control': 'no-store' }, status: httpStatusOk })

const putCacheInfo = (
  request: HttpServerRequest.HttpServerRequest,
  target: NixCacheObjectTarget,
  cacheKey: string,
): Effect.Effect<HttpServerResponse.HttpServerResponse, NixCacheProxyError, NixCacheBindings> =>
  Effect.gen(function* () {
    const bodyText = yield* readMetadataBodyText(request)
    const normalized = yield* parseAndValidateNixCacheInfo(bodyText).pipe(
      Effect.mapError((formatError) => httpReply(httpStatusBadRequest, formatError.reason)),
    )
    const { responseCache } = yield* NixCacheBindings
    yield* putToBucket('nix-cache-info', normalized, contentTypeForTarget(target))
    yield* responseCache.delete(cacheKey)
    return putOkResponse()
  })

const putNar = (
  request: HttpServerRequest.HttpServerRequest,
  target: NixCacheObjectTarget,
  cacheKey: string,
): Effect.Effect<HttpServerResponse.HttpServerResponse, NixCacheProxyError, NixCacheBindings> =>
  Effect.gen(function* () {
    const contentLength = yield* parseOptionalContentLength(request.headers['content-length'], maxNarUploadBytes)
    const bodyStream = yield* extractStreamingNarBody(request, () =>
      httpReply(httpStatusBadRequest, 'Failed to stream NAR request body'),
    )
    const { bucket, createFixedLengthStream, responseCache } = yield* NixCacheBindings
    if (Option.isSome(contentLength) && contentLength.value === zeroBytes) {
      yield* putToBucket(target.key, new Uint8Array(zeroBytes), contentTypeForTarget(target))
    } else if (Predicate.isNullish(bodyStream)) {
      if (Option.isSome(contentLength)) {
        return errorResponse(httpStatusBadRequest, 'NAR upload requires a request body')
      }
      yield* putToBucket(target.key, new Uint8Array(zeroBytes), contentTypeForTarget(target))
    } else if (Option.isSome(contentLength) && Predicate.isNotNullish(createFixedLengthStream)) {
      yield* Effect.tryPromise({
        catch: (cause) => makeNixCacheProxyError.R2StorageFailure({ cause, operation: 'put' }),
        try: async () =>
          putNarWithFixedLength({
            bodyStream,
            bucket,
            contentLength: contentLength.value,
            contentType: contentTypeForTarget(target),
            createFixedLengthStream,
            key: target.key,
          }),
      })
    } else {
      yield* putNarBufferedFallback(bodyStream, target)
    }
    yield* responseCache.delete(cacheKey)
    return putOkResponse()
  })

interface NarInfoTargetRef {
  key: string
  storeHash: string
}

const putNarinfo = (
  request: HttpServerRequest.HttpServerRequest,
  target: NarInfoTargetRef,
  cacheKey: string,
): Effect.Effect<HttpServerResponse.HttpServerResponse, NixCacheProxyError, NixCacheBindings | Signature.Signature> =>
  Effect.gen(function* () {
    const bodyText = yield* readMetadataBodyText(request)
    const { responseCache, signingKey } = yield* NixCacheBindings
    const parsedSigningKey = yield* parseNixSigningKey(Redacted.value(signingKey)).pipe(
      Effect.mapError(() => httpReply(httpStatusInternalServerError, 'Nix cache signing configuration error')),
    )
    const signedNarinfo = yield* parseAndSignNarinfo({
      expectedStoreHash: target.storeHash,
      rawText: bodyText,
      signingKey: parsedSigningKey,
    }).pipe(
      Effect.catchTags({
        NixCacheFormatError: (formatError) => failWithReply(httpStatusBadRequest, formatError.reason),
        NixSigningKeyError: () => failWithReply(httpStatusInternalServerError, 'Nix cache signing failure'),
      }),
    )
    yield* putToBucket(target.key, signedNarinfo, 'text/x-nix-narinfo')
    yield* responseCache.delete(cacheKey)
    return putOkResponse()
  })

const handlePut = (
  request: HttpServerRequest.HttpServerRequest,
  target: NixCacheObjectTarget,
  cacheKey: string,
): Effect.Effect<HttpServerResponse.HttpServerResponse, NixCacheProxyError, NixCacheBindings | Signature.Signature> =>
  Match.value(target).pipe(
    Match.tagsExhaustive({
      CacheInfo: (cacheInfoTarget) => putCacheInfo(request, cacheInfoTarget, cacheKey),
      Nar: (narTarget) => putNar(request, narTarget, cacheKey),
      NarInfo: (narInfoTarget) => putNarinfo(request, narInfoTarget, cacheKey),
    }),
  )

const handleRead = (
  request: HttpServerRequest.HttpServerRequest,
  target: NixCacheObjectTarget,
  cacheKey: string,
): Effect.Effect<HttpServerResponse.HttpServerResponse, NixCacheProxyError, NixCacheBindings> =>
  Effect.gen(function* () {
    const conditional = Array.some(Object.keys(request.headers), String.startsWith('if-'))
    const rangeHeader = request.method === 'GET' ? request.headers['range'] : undefined
    if (!conditional && Predicate.isNullish(rangeHeader)) {
      const { responseCache } = yield* NixCacheBindings
      const cached = yield* responseCache.match(cacheKey)
      if (Option.isSome(cached)) {
        return finalizeClientReadResponse(cached.value, target, request.method)
      }
    }
    return yield* readFromBucket({
      cacheKey,
      conditional,
      rangeHeader,
      request,
      target,
    })
  })

const describeR2StorageFailure = (operation: string, cause: unknown): Record<string, string> =>
  Predicate.isError(cause) ? { causeMessage: cause.message, causeName: cause.name, operation } : { operation }

const nixCacheKey = (key: string): string => `https://nix-cache.internal/v1/${encodeURIComponent(key)}`

const resolveValidatedTarget = (
  request: HttpServerRequest.HttpServerRequest,
): Effect.Effect<NixCacheObjectTarget, NixCacheProxyError> => {
  const targetUrl = resolveTargetUrl(request)
  if (Option.isNone(targetUrl)) {
    return failWithReply(httpStatusBadRequest, 'Invalid target URL')
  }
  if (!String.isEmpty(targetUrl.value.search)) {
    return failWithReply(httpStatusBadRequest, 'Query strings are not allowed on nix-cache paths')
  }
  const target = resolveNixCacheObjectTarget(targetUrl.value.pathname)
  if (Option.isSome(target)) {
    return Effect.succeed(target.value)
  }
  return request.method === 'PUT'
    ? failWithReply(httpStatusBadRequest, 'Invalid nix-cache object path')
    : Effect.fail(makeNixCacheProxyError.HttpReply({ response: emptyReply(httpStatusNotFound) }))
}

const catchNixCacheProxyErrors = <R>(
  effect: Effect.Effect<HttpServerResponse.HttpServerResponse, NixCacheProxyError, R>,
): Effect.Effect<HttpServerResponse.HttpServerResponse, never, R> =>
  effect.pipe(
    Effect.catchTags({
      HttpReply: ({ response }) => Effect.succeed(response),
      R2StorageFailure: ({ cause, operation }) =>
        Effect.logError('nix-cache.r2.failed').pipe(
          Effect.annotateLogs(describeR2StorageFailure(operation, cause)),
          Effect.as(errorResponse(httpStatusBadGateway, 'Nix cache storage error')),
        ),
    }),
  )

const handleNixCacheRequest = Effect.gen(function* () {
  const request = yield* HttpServerRequest.HttpServerRequest
  if (request.method !== 'GET' && request.method !== 'HEAD' && request.method !== 'PUT') {
    return emptyReply(httpStatusMethodNotAllowed, { allow: 'GET, HEAD, PUT' })
  }
  const target = yield* resolveValidatedTarget(request)
  const cacheKey = nixCacheKey(target.key)
  return request.method === 'PUT'
    ? yield* handlePut(request, target, cacheKey)
    : yield* handleRead(request, target, cacheKey)
}).pipe(catchNixCacheProxyErrors)

export const handleNixCacheReadOnlyRequest: Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  never,
  HttpServerRequest.HttpServerRequest | NixCacheBindings
> = Effect.gen(function* () {
  const request = yield* HttpServerRequest.HttpServerRequest
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return errorResponse(httpStatusForbidden, 'Read-only cache host allows only GET and HEAD methods')
  }
  const target = yield* resolveValidatedTarget(request)
  return yield* handleRead(request, target, nixCacheKey(target.key))
}).pipe(catchNixCacheProxyErrors)

export const nixCacheRoutes = [
  HttpRouter.route('*', '/nix-cache-info', handleNixCacheRequest),
  HttpRouter.route('*', '/:narinfo', handleNixCacheRequest),
  HttpRouter.route('*', '/nar/:nar', handleNixCacheRequest),
]

export const nixCacheReadOnlyRoutes = [
  ...routesForMethods(['GET', 'HEAD'], '/nix-cache-info', handleNixCacheReadOnlyRequest),
  ...routesForMethods(['GET', 'HEAD'], '/:narinfo', handleNixCacheReadOnlyRequest),
  ...routesForMethods(['GET', 'HEAD'], '/nar/:nar', handleNixCacheReadOnlyRequest),
]
