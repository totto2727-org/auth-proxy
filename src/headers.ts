import { Array, Predicate, String } from 'effect'
import { Headers } from 'effect/http'

// RFC 9110 Section 7.6.1 hop-by-hop headers (plus dynamic headers nominated by Connection).
export const hopByHopHeaderNames: ReadonlySet<string> = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

// Cloudflare Access trust-boundary headers (exact names + prefix).
export const cloudflareAccessHeaderPrefix = 'cf-access-'
export const cloudflareAccessHeaderNames: ReadonlySet<string> = new Set([
  'cf-access-authenticated-user-email',
  'cf-access-client-id',
  'cf-access-client-secret',
  'cf-access-domain',
  'cf-access-jwt-assertion',
  'cf-access-user',
])

// Cloudflare Gateway / Edge internal and client-identity-spoofing headers (exact names + `cf-` prefix).
export const cloudflareEdgeHeaderPrefix = 'cf-'
export const cloudflareGatewayEdgeHeaderNames: ReadonlySet<string> = new Set([
  'cf-connecting-ip',
  'cf-connecting-ipv6',
  'cf-ew-via',
  'cf-ipcountry',
  'cf-ray',
  'cf-team',
  'cf-visitor',
  'cf-worker',
  'true-client-ip',
])

// Client-supplied authentication headers terminated and replaced by auth-proxy.
export const clientAuthHeaderNames: ReadonlySet<string> = new Set(['authorization', 'proxy-authorization'])

// Origin and proxy forwarding headers stripped on cross-origin fetch and internal Service Binding boundaries.
export const xForwardedHeaderPrefix = 'x-forwarded-'
export const originForwardingHeaderNames: ReadonlySet<string> = new Set([
  'forwarded',
  'host',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-real-ip',
])

export interface HeaderSanitizePolicy {
  exactNames: ReadonlySet<string>
  prefixes: string[]
  stripConnectionNominated: boolean
}

export const composeHeaderSanitizePolicy = (...policies: HeaderSanitizePolicy[]): HeaderSanitizePolicy => {
  const exactNames = new Set<string>(
    Array.flatMap(policies, (policy) => Array.map([...policy.exactNames], (name) => String.toLowerCase(name))),
  )
  const prefixes = new Set<string>(
    Array.flatMap(policies, (policy) => Array.map(policy.prefixes, (prefix) => String.toLowerCase(prefix))),
  )
  const stripConnectionNominated = Array.some(policies, (policy) => policy.stripConnectionNominated)

  return {
    exactNames,
    prefixes: [...prefixes],
    stripConnectionNominated,
  }
}

export const hopByHopSanitizePolicy: HeaderSanitizePolicy = {
  exactNames: hopByHopHeaderNames,
  prefixes: [],
  stripConnectionNominated: true,
}

export const cloudflareAccessSanitizePolicy: HeaderSanitizePolicy = {
  exactNames: cloudflareAccessHeaderNames,
  prefixes: [cloudflareAccessHeaderPrefix],
  stripConnectionNominated: false,
}

export const cloudflareGatewayEdgeSanitizePolicy: HeaderSanitizePolicy = {
  exactNames: cloudflareGatewayEdgeHeaderNames,
  prefixes: [cloudflareEdgeHeaderPrefix],
  stripConnectionNominated: false,
}

export const clientAuthSanitizePolicy: HeaderSanitizePolicy = {
  exactNames: clientAuthHeaderNames,
  prefixes: [],
  stripConnectionNominated: false,
}

export const originForwardingSanitizePolicy: HeaderSanitizePolicy = {
  exactNames: originForwardingHeaderNames,
  prefixes: [xForwardedHeaderPrefix],
  stripConnectionNominated: false,
}

// Same-origin Gateway next() proxies (github, context7, monid, projektor):
// Strip hop-by-hop, Cloudflare Access, Cloudflare Gateway/Edge, and client auth headers before token injection.
export const gatewayNextProxyHeaderPolicy: HeaderSanitizePolicy = composeHeaderSanitizePolicy(
  hopByHopSanitizePolicy,
  cloudflareAccessSanitizePolicy,
  cloudflareGatewayEdgeSanitizePolicy,
  clientAuthSanitizePolicy,
)

// Cross-origin direct fetch proxy (auth-proxy-cloudflare-browser -> api.cloudflare.com):
// Additionally strip Host and X-Forwarded-* / Forwarded origin headers.
export const crossOriginDirectFetchHeaderPolicy: HeaderSanitizePolicy = composeHeaderSanitizePolicy(
  gatewayNextProxyHeaderPolicy,
  originForwardingSanitizePolicy,
)

// Internal Cloudflare Service Binding proxy (auth-proxy-fatedb -> env.FATEDB):
// Strip all external trust-boundary, hop-by-hop, client auth, and origin-forwarding headers.
export const internalServiceBindingHeaderPolicy: HeaderSanitizePolicy = composeHeaderSanitizePolicy(
  gatewayNextProxyHeaderPolicy,
  originForwardingSanitizePolicy,
)

const extractConnectionNominatedNames = (connectionValue: string | undefined): ReadonlySet<string> => {
  if (!Predicate.isString(connectionValue) || String.isEmpty(String.trim(connectionValue))) {
    return new Set()
  }
  const normalized = Array.filter(
    Array.map(String.split(',')(connectionValue), (part) => String.toLowerCase(String.trim(part))),
    (part) => !String.isEmpty(part),
  )
  return new Set(normalized)
}

const shouldStripHeader = (
  headerName: string,
  policy: HeaderSanitizePolicy,
  connectionNominated: ReadonlySet<string>,
): boolean => {
  const normalized = String.toLowerCase(headerName)
  if (policy.exactNames.has(normalized) || connectionNominated.has(normalized)) {
    return true
  }
  return Array.some(policy.prefixes, (prefix) => String.startsWith(prefix)(normalized))
}

export const sanitizeEffectHeaders = (headers: Headers.Headers, policy: HeaderSanitizePolicy): Headers.Headers => {
  const connectionValue = policy.stripConnectionNominated ? headers['connection'] : undefined
  const nominated = extractConnectionNominatedNames(Predicate.isString(connectionValue) ? connectionValue : undefined)
  return Array.reduce(Object.keys(headers), headers, (acc, key) =>
    shouldStripHeader(key, policy, nominated) ? Headers.remove(acc, key) : acc,
  )
}

export const sanitizeWebHeaders = (headers: globalThis.Headers, policy: HeaderSanitizePolicy): globalThis.Headers => {
  const connectionValue = policy.stripConnectionNominated ? (headers.get('connection') ?? undefined) : undefined
  const nominated = extractConnectionNominatedNames(connectionValue)
  const sanitized = new globalThis.Headers()
  headers.forEach((value, key) => {
    if (!shouldStripHeader(key, policy, nominated)) {
      sanitized.append(key, value)
    }
  })
  return sanitized
}
