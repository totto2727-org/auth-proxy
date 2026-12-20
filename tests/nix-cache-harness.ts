import { NodeServices } from '@effect/platform-node'
import { Array, Data, DateTime, Effect, FileSystem, Layer, Option, Path, Predicate, Stream, String } from 'effect'
import { SecureRandom, Signature } from 'effect/crypto'
import { Base64 } from 'effect/encoding'
import { ChildProcess, ChildProcessSpawner } from 'effect/process'

import type {
  CloudflareCacheAdapter,
  CreateFixedLengthStream,
  FixedLengthByteStream,
  NixCacheBucketClient,
  NixCacheObjectMetadata,
  NixCacheObjectWithBody,
} from '#src/nix-cache-bindings.ts'

const textEncoder = new TextEncoder()
const initialVersion = 1
const versionStep = 1
const zeroOffset = 0
const zeroExitCode = 0

export const signatureTestLayer = Signature.layerWebCrypto.pipe(
  // oxlint-disable-next-line rules/no-effect-provide -- Test harness composes WebCrypto Signature layer for Ed25519 tests.
  Layer.provideMerge(SecureRandom.layerWebCrypto),
)

export const runWithSignature = <A, E>(effect: Effect.Effect<A, E, Signature.Signature>): Effect.Effect<A, E> =>
  effect.pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides WebCrypto Signature layer to unit tests.
    Effect.provide(signatureTestLayer),
  )

interface StoredBucketEntry {
  bytes: Uint8Array
  etag: string
  uploaded: DateTime.Utc
}

const concatUint8Arrays = (chunks: Uint8Array[]): Uint8Array => {
  const totalLength = Array.reduce(chunks, zeroOffset, (sum, chunk) => sum + chunk.byteLength)
  const merged = new Uint8Array(totalLength)
  Array.reduce(chunks, zeroOffset, (offset, chunk) => {
    merged.set(chunk, offset)
    return offset + chunk.byteLength
  })
  return merged
}

const readStreamBytes = async (stream: ReadableStream): Promise<Uint8Array> => {
  const reader = stream.getReader()
  const chunks: Uint8Array[] = []
  const readLoop = async (): Promise<void> => {
    const result = await reader.read()
    if (result.done) {
      return
    }
    if (result.value instanceof Uint8Array) {
      chunks.push(result.value)
    }
    await readLoop()
  }
  await readLoop()
  return concatUint8Arrays(chunks)
}

const toReadableStream = (bytes: Uint8Array): ReadableStream =>
  new ReadableStream({
    start(controller) {
      controller.enqueue(bytes)
      controller.close()
    },
  })

class MockR2StreamError extends Data.TaggedError('MockR2StreamError')<{
  message: string
}> {}

export interface MockNixCacheBucketOptions {
  requireKnownLengthStream?: boolean | undefined
}

const knownLengthStreams = new WeakSet<ReadableStream>()

export interface MockFixedLengthStreamTracker {
  createFixedLengthStream: CreateFixedLengthStream
  createdLengths: () => number[]
}

export const makeMockFixedLengthStreamTracker = (): MockFixedLengthStreamTracker => {
  const lengths: number[] = []
  const createFixedLengthStream: CreateFixedLengthStream = (expectedLength) => {
    lengths.push(expectedLength)
    const state = { written: 0 }
    const transform = new TransformStream<Uint8Array, Uint8Array>({
      flush(controller) {
        if (state.written !== expectedLength) {
          controller.error(
            new MockR2StreamError({
              message: `FixedLengthStream expected ${expectedLength} bytes, got ${state.written}`,
            }),
          )
        }
      },
      transform(chunk, controller) {
        state.written += chunk.byteLength
        if (state.written > expectedLength) {
          controller.error(
            new MockR2StreamError({
              message: `FixedLengthStream expected ${expectedLength} bytes, exceeded with ${state.written}`,
            }),
          )
          return
        }
        controller.enqueue(chunk)
      },
    })
    knownLengthStreams.add(transform.readable)
    const streamPair: FixedLengthByteStream = {
      readable: transform.readable,
      writable: transform.writable,
    }
    return streamPair
  }
  return {
    createFixedLengthStream,
    createdLengths: () => [...lengths],
  }
}

export interface MockNixCacheBucket {
  bucket: NixCacheBucketClient
  getCount: () => number
  headCount: () => number
  putCount: () => number
  rawBytes: (key: string) => Uint8Array | undefined
}

const decodePutPayload = async (
  value: ReadableStream | Uint8Array | string,
  requireKnownLengthStream: boolean,
): Promise<Uint8Array> => {
  if (Predicate.isString(value)) {
    return textEncoder.encode(value)
  }
  if (value instanceof Uint8Array) {
    return value
  }
  if (requireKnownLengthStream && !knownLengthStreams.has(value)) {
    throw new MockR2StreamError({
      message: 'Provided readable stream must have a known length (request/response body or via FixedLengthStream)',
    })
  }
  return readStreamBytes(value)
}

export const makeMockNixCacheBucket = (bucketOptions?: MockNixCacheBucketOptions): MockNixCacheBucket => {
  const requireKnownLengthStream = bucketOptions?.requireKnownLengthStream ?? false
  const store = new Map<string, StoredBucketEntry>()
  const counters = { get: 0, head: 0, put: 0, version: initialVersion }

  const makeMetadata = (entry: StoredBucketEntry): NixCacheObjectMetadata => ({
    etag: entry.etag,
    httpEtag: `"${entry.etag}"`,
    size: entry.bytes.byteLength,
    uploaded: entry.uploaded,
  })

  const bucket: NixCacheBucketClient = {
    get: async (key, options) => {
      await Promise.resolve()
      counters.get += versionStep
      const entry = store.get(key)
      if (Predicate.isNotNullish(entry)) {
        const metadata = makeMetadata(entry)
        if (Predicate.isNotNullish(options?.onlyIf) && options.onlyIf.etagMatches !== entry.etag) {
          return metadata
        }
        const slice = Predicate.isNotNullish(options?.range)
          ? entry.bytes.slice(options.range.offset, options.range.offset + options.range.length)
          : entry.bytes
        const result: NixCacheObjectWithBody = {
          ...metadata,
          body: toReadableStream(slice),
        }
        return result
      }
      return Option.getOrUndefined(Option.none())
    },
    head: async (key) => {
      await Promise.resolve()
      counters.head += versionStep
      const entry = store.get(key)
      return Predicate.isNullish(entry) ? undefined : makeMetadata(entry)
    },
    put: async (key, value) => {
      counters.put += versionStep
      const bytes = await decodePutPayload(value, requireKnownLengthStream)
      const { version } = counters
      counters.version += versionStep
      const uploaded = DateTime.nowUnsafe()
      store.set(key, {
        bytes,
        etag: `etag-${version}`,
        uploaded,
      })
      return makeMetadata({ bytes, etag: `etag-${version}`, uploaded })
    },
  }

  return {
    bucket,
    getCount: () => counters.get,
    headCount: () => counters.head,
    putCount: () => counters.put,
    rawBytes: (key) => store.get(key)?.bytes,
  }
}

export interface MockCloudflareCache {
  cache: CloudflareCacheAdapter
  deleteCount: () => number
  flush: () => Promise<void>
  hitCount: () => number
  putCount: () => number
  waitUntil: (promise: Promise<unknown>) => void
}

export const makeMockCloudflareCache = (): MockCloudflareCache => {
  const entries = new Map<string, Response>()
  const pending: Promise<unknown>[] = []
  const counters = { delete: 0, hit: 0, put: 0 }

  const cache: CloudflareCacheAdapter = {
    delete: async (key) => {
      await Promise.resolve()
      counters.delete += versionStep
      return entries.delete(key)
    },
    match: async (key) => {
      await Promise.resolve()
      const existing = entries.get(key)
      if (Predicate.isNotNullish(existing)) {
        counters.hit += versionStep
        return existing.clone()
      }
      return Option.getOrUndefined(Option.none())
    },
    put: async (key, response) => {
      await Promise.resolve()
      counters.put += versionStep
      entries.set(key, response.clone())
    },
  }

  return {
    cache,
    deleteCount: () => counters.delete,
    flush: async () => {
      await Promise.all(pending.splice(zeroOffset))
    },
    hitCount: () => counters.hit,
    putCount: () => counters.put,
    waitUntil: (promise) => {
      pending.push(promise)
    },
  }
}

export const generateTestNixSigningKey = (keyName: string): Effect.Effect<string> =>
  runWithSignature(
    Effect.gen(function* () {
      const signatureService = yield* Signature.Signature
      const { privateKey, publicKey } = yield* signatureService.generateKeyPair(Signature.ed25519)
      const seed = yield* Signature.toBytes(privateKey)
      const pubBytes = yield* Signature.toBytes(publicKey)
      const keypair = new Uint8Array(seed.byteLength + pubBytes.byteLength)
      keypair.set(seed, zeroOffset)
      keypair.set(pubBytes, seed.byteLength)
      return `${keyName}:${Base64.encode(keypair)}`
    }),
  ).pipe(Effect.orDie)

export interface VerifyWithNixCliInput {
  cacheInfo: string
  narinfoBody: string
  publicKey: string
  storeHash: string
  storePath: string
}

export const verifyNarinfoWithNixCli = ({
  cacheInfo,
  narinfoBody,
  publicKey,
  storeHash,
  storePath,
}: VerifyWithNixCliInput): Effect.Effect<boolean> =>
  Effect.scoped(
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
      const tempDir = yield* fs.makeTempDirectoryScoped({ prefix: 'auth-proxy-nix-verify-' })
      yield* fs.makeDirectory(path.join(tempDir, 'nar'), { recursive: true })
      yield* fs.writeFileString(path.join(tempDir, 'nix-cache-info'), cacheInfo)
      yield* fs.writeFileString(path.join(tempDir, `${storeHash}.narinfo`), narinfoBody)
      const pathInfoCmd = ChildProcess.make('nix', ['path-info', '--store', `file://${tempDir}`, '--json', storePath])
      const pathInfoExit = yield* spawner.exitCode(pathInfoCmd)
      const verifyCmd = ChildProcess.make('nix', [
        'store',
        'verify',
        '--no-contents',
        '--store',
        `file://${tempDir}`,
        '--trusted-public-keys',
        publicKey,
        '--sigs-needed',
        '1',
        storePath,
      ])
      const verifyExit = yield* spawner.exitCode(verifyCmd)
      return pathInfoExit === zeroExitCode && verifyExit === zeroExitCode
    }),
  ).pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides NodeServices for real nix CLI verification.
    Effect.provide(NodeServices.layer),
    Effect.orDie,
  )

export const convertSecretKeyWithNixCli = (secretKey: string): Effect.Effect<string> =>
  Effect.scoped(
    Effect.gen(function* () {
      const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
      const command = ChildProcess.make('nix', ['key', 'convert-secret-to-public'], {
        stdin: Stream.make(textEncoder.encode(secretKey)),
      })
      const output = yield* spawner.string(command)
      return String.trim(output)
    }),
  ).pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides NodeServices for real nix CLI key conversion.
    Effect.provide(NodeServices.layer),
    Effect.orDie,
  )
