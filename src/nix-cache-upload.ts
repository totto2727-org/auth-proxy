import { Array, Effect, Option } from 'effect'
import { HttpServerRequest } from 'effect/http'

import type { CreateFixedLengthStream, FixedLengthByteStream, NixCacheBucketClient } from './nix-cache-bindings.ts'

const zeroBytes = 0

export const extractStreamingNarBody = <E>(
  request: HttpServerRequest.HttpServerRequest,
  onStreamError: () => E,
): Effect.Effect<ReadableStream<Uint8Array> | null, E> => {
  // oxlint-disable-next-line rules/no-web-http -- Preserves zero-copy Cloudflare ReadableStream from the incoming Request for streaming R2 uploads.
  if (request.source instanceof Request) {
    return Effect.succeed(request.source.body)
  }
  return HttpServerRequest.toWeb(request).pipe(
    Effect.map((webRequest) => webRequest.body),
    Effect.mapError(onStreamError),
  )
}

const concatByteChunks = (chunks: Uint8Array[], totalBytes: number): Uint8Array => {
  const merged = new Uint8Array(totalBytes)
  Array.reduce(chunks, zeroBytes, (offset, chunk) => {
    merged.set(chunk, offset)
    return offset + chunk.byteLength
  })
  return merged
}

export const readBoundedStreamBytes = async (
  stream: ReadableStream<Uint8Array>,
  maxBytes: number,
): Promise<Option.Option<Uint8Array>> => {
  const reader = stream.getReader()
  const chunks: Uint8Array[] = []
  const readNext = async (accumulated: number): Promise<Option.Option<Uint8Array>> => {
    const result = await reader.read()
    if (result.done) {
      return Option.some(concatByteChunks(chunks, accumulated))
    }
    const nextTotal = accumulated + result.value.byteLength
    if (nextTotal > maxBytes) {
      await reader.cancel()
      return Option.none()
    }
    chunks.push(result.value)
    return readNext(nextTotal)
  }
  return readNext(zeroBytes)
}

export interface FixedLengthPutInput {
  bodyStream: ReadableStream<Uint8Array>
  bucket: NixCacheBucketClient
  contentLength: number
  contentType: string
  createFixedLengthStream: CreateFixedLengthStream
  key: string
}

const runPutAndCancelOnFailure = async (options: {
  bucket: NixCacheBucketClient
  contentType: string
  fixedStream: FixedLengthByteStream
  key: string
}): Promise<void> => {
  try {
    await options.bucket.put(options.key, options.fixedStream.readable, {
      httpMetadata: { contentType: options.contentType },
    })
  } catch (putError) {
    try {
      await options.fixedStream.readable.cancel(putError)
    } catch {
      // Ignore secondary cancellation errors when the stream is already locked or errored.
    }
    throw putError
  }
}

export const putNarWithFixedLength = async ({
  bodyStream,
  bucket,
  contentLength,
  contentType,
  createFixedLengthStream,
  key,
}: FixedLengthPutInput): Promise<void> => {
  const fixedStream = createFixedLengthStream(contentLength)
  const [putResult, pipeResult] = await Promise.allSettled([
    runPutAndCancelOnFailure({ bucket, contentType, fixedStream, key }),
    bodyStream.pipeTo(fixedStream.writable),
  ])
  if (putResult.status === 'rejected') {
    throw putResult.reason
  }
  if (pipeResult.status === 'rejected') {
    throw pipeResult.reason
  }
}
