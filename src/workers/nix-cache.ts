import type { ExecutionContext } from '@cloudflare/workers-types'
import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { WorkerEntrypoint } from 'cloudflare:workers'
import { DateTime, Predicate } from 'effect'

import type { NixCacheProxyEnv } from '#alchemy'
import type {
  CloudflareCacheAdapter,
  NixCacheBucketClient,
  NixCacheGetOptions,
  NixCacheObjectMetadata,
  NixCacheObjectWithBody,
  NixCachePutOptions,
} from '#src/nix-cache-bindings.ts'

import { createNixCacheProxyRuntime } from './nix-cache-runtime.ts'
import type { NixCacheProxyRuntimeEnv } from './nix-cache-runtime.ts'

const nixCacheApiNamespace = 'nix-cache'

// Static isolate-level runtime: compiles the router once and injects per-request env without caching env.
const runtime = createNixCacheProxyRuntime()

type RawR2Bucket = NixCacheProxyEnv['NIX_CACHE_BUCKET']
type RawR2Object = NonNullable<Awaited<ReturnType<RawR2Bucket['head']>>>
type RawR2GetResult = RawR2Object | Awaited<ReturnType<RawR2Bucket['get']>>

const toObjectMetadata = (object: RawR2Object): NixCacheObjectMetadata => ({
  etag: object.etag,
  httpEtag: object.httpEtag,
  size: object.size,
  uploaded: DateTime.fromDateUnsafe(object.uploaded),
})

const toObjectResult = (object: RawR2GetResult): NixCacheObjectWithBody | NixCacheObjectMetadata | undefined => {
  if (Predicate.isNullish(object)) {
    return undefined
  }
  const metadata = toObjectMetadata(object)
  return 'body' in object ? { ...metadata, body: object.body } : metadata
}

const getFromR2 = async (
  bucket: RawR2Bucket,
  key: string,
  options: NixCacheGetOptions | undefined,
): Promise<RawR2GetResult> => {
  if (Predicate.isNullish(options)) {
    return bucket.get(key)
  }
  if (Predicate.isNotNullish(options.onlyIf) && Predicate.isNotNullish(options.range)) {
    return bucket.get(key, { onlyIf: options.onlyIf, range: options.range })
  }
  if (Predicate.isNotNullish(options.onlyIf)) {
    return bucket.get(key, { onlyIf: options.onlyIf })
  }
  if (Predicate.isNotNullish(options.range)) {
    return bucket.get(key, { range: options.range })
  }
  return bucket.get(key)
}

interface PutToR2Input {
  bucket: RawR2Bucket
  key: string
  options: NixCachePutOptions | undefined
  value: ReadableStream | Uint8Array | string
}

const putToR2 = async ({ bucket, key, options, value }: PutToR2Input): Promise<unknown> => {
  const contentType = options?.httpMetadata?.contentType
  return Predicate.isNotNullish(contentType)
    ? bucket.put(key, value, { httpMetadata: { contentType } })
    : bucket.put(key, value)
}

const adaptR2Bucket = (bucket: RawR2Bucket): NixCacheBucketClient => ({
  get: async (key, options) => {
    const object = await getFromR2(bucket, key, options)
    return toObjectResult(object)
  },
  head: async (key) => {
    const object = await bucket.head(key)
    return Predicate.isNullish(object) ? undefined : toObjectMetadata(object)
  },
  put: async (key, value, options) => putToR2({ bucket, key, options, value }),
})

const toRuntimeEnv = (env: NixCacheProxyEnv, ctx: Pick<ExecutionContext, 'waitUntil'>): NixCacheProxyRuntimeEnv => {
  const workerCache: CloudflareCacheAdapter = {
    delete: async (key) => {
      const cache = await caches.open(nixCacheApiNamespace)
      return cache.delete(key)
    },
    match: async (key) => {
      const cache = await caches.open(nixCacheApiNamespace)
      return cache.match(key)
    },
    put: async (key, response) => {
      const cache = await caches.open(nixCacheApiNamespace)
      await cache.put(key, response)
    },
  }
  return {
    CF_ACCESS_AUD: env.CF_ACCESS_AUD,
    CF_ACCESS_READ_AUD: env.CF_ACCESS_READ_AUD,
    CF_ACCESS_TEAM_DOMAIN: env.CF_ACCESS_TEAM_DOMAIN,
    NIX_CACHE_BUCKET: adaptR2Bucket(env.NIX_CACHE_BUCKET),
    NIX_CACHE_SIGNING_KEY: env.NIX_CACHE_SIGNING_KEY,
    cache: workerCache,
    createFixedLengthStream: (expectedLength) => new FixedLengthStream(expectedLength),
    waitUntil: (promise) => {
      ctx.waitUntil(promise)
    },
  }
}

// Cloudflare Gateway Forward invokes the named GatewayMiddleware WorkerEntrypoint class directly.
export class GatewayMiddleware extends WorkerEntrypoint<NixCacheProxyEnv> {
  public async handle(
    request: Request,
    context: GatewayMiddlewareContext,
    next: GatewayMiddlewareNext,
  ): Promise<Response> {
    const response = await runtime.handleGateway({
      context,
      env: toRuntimeEnv(this.env, this.ctx),
      next,
      request,
    })
    return response
  }
}

const workerHandler = {
  async fetch(request: Request, env: NixCacheProxyEnv, ctx: ExecutionContext): Promise<Response> {
    const response = await runtime.handleFetch(request, toRuntimeEnv(env, ctx))
    return response
  },
}

// oxlint-disable-next-line import/no-default-export -- Cloudflare Workers default fetch handler requires default export.
export default workerHandler
