import { Context, Effect, Option, Predicate, Schema } from 'effect'
import type { DateTime, Redacted } from 'effect'
import { HttpServerResponse } from 'effect/http'

const decodeContentLength = Schema.decodeUnknownOption(Schema.NumberFromString.check(Schema.isInt()))

export interface NixCacheObjectMetadata {
  etag: string
  httpEtag: string
  size: number
  uploaded: DateTime.Utc
}

export interface NixCacheObjectWithBody extends NixCacheObjectMetadata {
  body: ReadableStream
}

export interface NixCacheGetOptions {
  onlyIf?: { etagMatches: string } | undefined
  range?: { offset: number; length: number } | undefined
}

export interface NixCachePutOptions {
  httpMetadata?: { contentType?: string | undefined } | undefined
}

export interface FixedLengthByteStream {
  readable: ReadableStream<Uint8Array>
  writable: WritableStream<Uint8Array>
}

export type CreateFixedLengthStream = (expectedLength: number) => FixedLengthByteStream

export interface NixCacheBucketClient {
  head: (key: string) => Promise<NixCacheObjectMetadata | undefined>
  get: (
    key: string,
    options?: NixCacheGetOptions,
  ) => Promise<NixCacheObjectWithBody | NixCacheObjectMetadata | undefined>
  put: (key: string, value: ReadableStream | Uint8Array | string, options?: NixCachePutOptions) => Promise<unknown>
}

export interface NixCacheResponseCacheShape {
  match: (key: string) => Effect.Effect<Option.Option<HttpServerResponse.HttpServerResponse>>
  put: (
    key: string,
    response: HttpServerResponse.HttpServerResponse,
  ) => Effect.Effect<HttpServerResponse.HttpServerResponse>
  delete: (key: string) => Effect.Effect<void>
}

export interface CloudflareCacheAdapter {
  match: (key: string) => Promise<Response | undefined>
  put: (key: string, response: Response) => Promise<void>
  delete: (key: string) => Promise<boolean>
}

export interface NixCacheBindingsShape {
  bucket: NixCacheBucketClient
  createFixedLengthStream?: CreateFixedLengthStream | undefined
  responseCache: NixCacheResponseCacheShape
  signingKey: Redacted.Redacted
}

export class NixCacheBindings extends Context.Service<NixCacheBindings, NixCacheBindingsShape>()(
  'auth-proxy/NixCacheBindings',
) {}

const fromWebResponse = (response: Response): HttpServerResponse.HttpServerResponse => {
  const contentLengthHeader = response.headers.get('content-length')
  const contentLength = Predicate.isNotNullish(contentLengthHeader)
    ? Option.getOrUndefined(decodeContentLength(contentLengthHeader))
    : undefined
  const baseOptions = {
    contentType: response.headers.get('content-type') ?? undefined,
    headers: response.headers,
    status: response.status,
  }
  return Predicate.isNotNullish(contentLength)
    ? HttpServerResponse.raw(response.body, { ...baseOptions, contentLength })
    : HttpServerResponse.raw(response.body, baseOptions)
}

const writeCacheEntry = (cache: CloudflareCacheAdapter, key: string, response: Response): Effect.Effect<void> =>
  Effect.tryPromise(async () => cache.put(key, response)).pipe(
    Effect.tapError(() => Effect.logWarning('nix-cache.cache-api.put-failed')),
    Effect.ignore,
  )

export const makeNixCacheResponseCache = (options: {
  cache: CloudflareCacheAdapter
  waitUntil: (promise: Promise<unknown>) => void
}): NixCacheResponseCacheShape => ({
  delete: (key) =>
    Effect.tryPromise(async () => options.cache.delete(key)).pipe(
      Effect.asVoid,
      Effect.tapError(() => Effect.logWarning('nix-cache.cache-api.delete-failed')),
      Effect.ignore,
    ),
  match: (key) =>
    Effect.tryPromise(async () => options.cache.match(key)).pipe(
      Effect.map((response) => Option.fromNullishOr(response).pipe(Option.map(fromWebResponse))),
      Effect.orElseSucceed(() => Option.none()),
    ),
  put: (key, response) =>
    Effect.sync(() => {
      const webResponse = HttpServerResponse.toWeb(response)
      const cachedClone = webResponse.clone()
      // oxlint-disable-next-line rules/no-effect-runtime-run -- Cloudflare waitUntil requires a Promise for background Cache API writes.
      options.waitUntil(Effect.runPromise(writeCacheEntry(options.cache, key, cachedClone)))
      return fromWebResponse(webResponse)
    }),
})

export const noopNixCacheResponseCache: NixCacheResponseCacheShape = {
  delete: () => Effect.void,
  match: () => Effect.succeed(Option.none()),
  put: (_key, response) => Effect.succeed(response),
}
