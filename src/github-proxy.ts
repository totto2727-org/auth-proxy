import { Array, Data, Effect, Match, Option, Predicate, Redacted, Schema, String } from 'effect'
import { Base64 } from 'effect/encoding'
import { HttpBody, HttpClientRequest } from 'effect/http'
import type { HttpClient } from 'effect/http'

import type { GitHubAppTokenProviderShape } from './github-app.ts'
import { isAllowedGitHubOwner } from './github-owner.ts'
import { classifyGraphQLPayload, extractGraphQLTargetHint } from './graphql.ts'
import { httpStatusMultipleChoices, httpStatusOk } from './http-status.ts'
import { makeDomainProxyError, makeProxyDecision, withInjectedHeader } from './proxy.ts'
import type { DomainProxyError, ProxyDecision, ProxyError, ProxyHandler, ProxyRequestContext } from './proxy.ts'
import { SecretStore } from './secrets.ts'

export type GraphQLNodeOwnerResolver = (
  nodeId: string,
  readToken: Redacted.Redacted,
) => Effect.Effect<Option.Option<string>, DomainProxyError>

export interface GitHubProxyConfig {
  allowedOwners: string[]
  allowedRepos?: string[] | undefined
  markerHeaderName?: string | undefined
  requireMarkerForBrowserTraffic?: boolean | undefined
  appTokenProvider: GitHubAppTokenProviderShape
  resolveGraphQLNodeOwner?: GraphQLNodeOwnerResolver | undefined
}

const githubHosts: string[] = ['github.com', 'api.github.com', 'uploads.github.com']
const firstSegmentIndex = 0
const secondSegmentIndex = 1
const thirdSegmentIndex = 2
const gitRepoPrefixSegments = 2
const minGitSegments = 3
const emptyBufferLength = 0

const resolveNodeOwnerQuery = `query ResolveNodeOwner($id: ID!) {
  node(id: $id) {
    ... on Repository { owner { login } }
    ... on Issue { repository { owner { login } } }
    ... on PullRequest { repository { owner { login } } }
    ... on Discussion { repository { owner { login } } }
    ... on Release { repository { owner { login } } }
    ... on Commit { repository { owner { login } } }
    ... on Organization { login }
    ... on User { login }
  }
}`

const LoginStruct = Schema.Struct({ login: Schema.String })
const RepoOwnerStruct = Schema.Struct({ owner: LoginStruct })
const NodeStruct = Schema.Struct({
  login: Schema.optional(Schema.NullOr(Schema.String)),
  owner: Schema.optional(Schema.NullOr(LoginStruct)),
  repository: Schema.optional(Schema.NullOr(RepoOwnerStruct)),
})
const NodeDataStruct = Schema.Struct({
  node: Schema.optional(Schema.NullOr(NodeStruct)),
})
const NodeOwnerPayload = Schema.Struct({
  data: Schema.optional(Schema.NullOr(NodeDataStruct)),
})

const decodeNodeOwnerJson = Schema.decodeEffect(Schema.fromJsonString(NodeOwnerPayload))

export const makeGraphQLNodeOwnerResolver =
  (httpClient: HttpClient.HttpClient, apiBaseUrl = 'https://api.github.com'): GraphQLNodeOwnerResolver =>
  (nodeId, readToken) =>
    Effect.gen(function* () {
      const body = JSON.stringify({ query: resolveNodeOwnerQuery, variables: { id: nodeId } })
      const request = HttpClientRequest.post(`${apiBaseUrl}/graphql`).pipe(
        HttpClientRequest.setHeaders({
          accept: 'application/vnd.github+json',
          authorization: `Bearer ${Redacted.value(readToken)}`,
          'content-type': 'application/json',
          'user-agent': 'totto2727-auth-proxy',
        }),
        HttpClientRequest.setBody(HttpBody.text(body, 'application/json')),
      )
      const response = yield* httpClient.execute(request).pipe(
        Effect.mapError((cause) =>
          makeDomainProxyError.GitHubAppAuthFailure({
            cause,
            message: 'Failed to resolve GraphQL node owner',
          }),
        ),
      )
      if (response.status < httpStatusOk || response.status >= httpStatusMultipleChoices) {
        return Option.none()
      }
      const text = yield* response.text.pipe(Effect.orElseSucceed(() => ''))
      const decodedOption = yield* decodeNodeOwnerJson(text).pipe(Effect.option)
      const node = Option.isSome(decodedOption) ? decodedOption.value.data?.node : undefined
      const resolved = node?.repository?.owner.login ?? node?.owner?.login ?? node?.login
      return Predicate.isString(resolved) && !String.isEmpty(resolved) ? Option.some(resolved) : Option.none()
    })

const isReadMethod = (method: string): boolean => method === 'GET' || method === 'HEAD'

const isWriteMethod = (method: string): boolean =>
  method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE'

const pathSegments = (pathname: string): string[] =>
  Array.filter(String.split('/')(pathname), (segment) => !String.isEmpty(segment))

const isAllowedOwnerOrRepo = (owner: string, repo: Option.Option<string>, config: GitHubProxyConfig): boolean => {
  if (isAllowedGitHubOwner(owner, config.allowedOwners)) {
    return true
  }
  if (Option.isSome(repo) && Predicate.isNotNullish(config.allowedRepos)) {
    const fullName = `${String.toLowerCase(owner)}/${String.toLowerCase(repo.value)}`
    return Array.some(config.allowedRepos, (allowed) => String.toLowerCase(allowed) === fullName)
  }
  return false
}

const extractAllowedRestWriteOwner = (pathname: string, config: GitHubProxyConfig): Option.Option<string> => {
  const segments = pathSegments(pathname)
  const first = Array.get(segments, firstSegmentIndex)
  const second = Array.get(segments, secondSegmentIndex)
  if (Option.isNone(first) || Option.isNone(second)) {
    return Option.none()
  }
  if (first.value === 'repos') {
    const third = Array.get(segments, thirdSegmentIndex)
    return Option.isSome(third) && isAllowedOwnerOrRepo(second.value, third, config)
      ? Option.some(second.value)
      : Option.none()
  }
  if (first.value === 'orgs') {
    return isAllowedOwnerOrRepo(second.value, Option.none(), config) ? Option.some(second.value) : Option.none()
  }
  return Option.none()
}

type GitHttpOperation = Data.TaggedEnum<{
  ReceivePack: { owner: string; repo: string }
  UploadPack: { operation: 'git-upload-pack' }
  Other: { operation: 'other' }
}>

const makeGitHttpOperation = Data.taggedEnum<GitHttpOperation>()

const stripGitSuffix = (repo: string): string =>
  String.endsWith('.git')(repo) ? String.slice(firstSegmentIndex, repo.length - '.git'.length)(repo) : repo

const classifyGitHttps = (method: string, targetUrl: URL): GitHttpOperation => {
  const segments = pathSegments(targetUrl.pathname)
  if (segments.length < minGitSegments) {
    return makeGitHttpOperation.Other({ operation: 'other' })
  }
  const owner = Array.get(segments, firstSegmentIndex)
  const rawRepo = Array.get(segments, secondSegmentIndex)
  if (Option.isNone(owner) || Option.isNone(rawRepo)) {
    return makeGitHttpOperation.Other({ operation: 'other' })
  }
  const repo = stripGitSuffix(rawRepo.value)
  const tailPath = Array.join(Array.drop(segments, gitRepoPrefixSegments), '/')
  if (method === 'POST' && tailPath === 'git-receive-pack') {
    return makeGitHttpOperation.ReceivePack({ owner: owner.value, repo })
  }
  if (method === 'POST' && tailPath === 'git-upload-pack') {
    return makeGitHttpOperation.UploadPack({ operation: 'git-upload-pack' })
  }
  if (isReadMethod(method) && tailPath === 'info/refs') {
    const service = targetUrl.searchParams.get('service')
    if (service === 'git-receive-pack') {
      return makeGitHttpOperation.ReceivePack({ owner: owner.value, repo })
    }
    if (service === 'git-upload-pack') {
      return makeGitHttpOperation.UploadPack({ operation: 'git-upload-pack' })
    }
  }
  return makeGitHttpOperation.Other({ operation: 'other' })
}

const basicAuthHeader = (token: Redacted.Redacted): string =>
  `Basic ${Base64.encode(`x-access-token:${Redacted.value(token)}`)}`

const bearerAuthHeader = (token: Redacted.Redacted): string => `Bearer ${Redacted.value(token)}`

const isAutomatedClientRequest = (context: ProxyRequestContext): boolean => {
  const userAgent = String.toLowerCase(context.request.headers['user-agent'] ?? '')
  return (
    String.startsWith('git/')(userAgent) ||
    String.startsWith('github cli')(userAgent) ||
    String.startsWith('gh/')(userAgent) ||
    Predicate.isNotNullish(context.request.headers['authorization'])
  )
}

const shouldBypassForHumanBrowser = (
  context: ProxyRequestContext,
  config: GitHubProxyConfig,
): Effect.Effect<boolean, never, SecretStore> => {
  if (config.requireMarkerForBrowserTraffic !== true) {
    return Effect.succeed(false)
  }
  return Effect.gen(function* () {
    const store = yield* SecretStore
    const marker = yield* store.getOptional('AGENT_MARKER_TOKEN')
    if (Option.isNone(marker)) {
      return false
    }
    const markerValue = Redacted.value(marker.value)
    const headerName = String.toLowerCase(config.markerHeaderName ?? 'x-auth-proxy-marker')
    if (context.request.headers[headerName] === markerValue) {
      return false
    }
    const authHeader = context.request.headers['authorization'] ?? ''
    if (String.includes(markerValue)(authHeader)) {
      return false
    }
    return !isAutomatedClientRequest(context)
  })
}

const stripAgentMarker = (config: GitHubProxyConfig): string[] => {
  const markerHeader = String.toLowerCase(config.markerHeaderName ?? 'x-auth-proxy-marker')
  return ['authorization', markerHeader]
}

const authorizeGitHttps = (
  context: ProxyRequestContext,
  config: GitHubProxyConfig,
  headersToStrip: string[],
): Effect.Effect<ProxyDecision, ProxyError, SecretStore> => {
  const method = String.toUpperCase(context.request.method)
  return Match.value(classifyGitHttps(method, context.targetUrl)).pipe(
    Match.tagsExhaustive({
      Other: () => {
        if (isReadMethod(method)) {
          return Effect.gen(function* () {
            const secrets = yield* SecretStore
            const readToken = yield* secrets.get('GITHUB_READ_ALL_TOKEN')
            return makeProxyDecision.Forward({
              headers: withInjectedHeader({
                headerName: 'authorization',
                headers: context.request.headers,
                headerValue: basicAuthHeader(readToken),
                stripHeaders: headersToStrip,
              }),
            })
          })
        }
        return Effect.fail(
          makeDomainProxyError.ProxyForbidden({
            reason: `Write request to github.com path ${context.targetUrl.pathname} is not allowed`,
          }),
        )
      },
      ReceivePack: ({ owner, repo }) => {
        if (!isAllowedOwnerOrRepo(owner, Option.some(repo), config)) {
          return Effect.fail(
            makeDomainProxyError.ProxyForbidden({
              reason: `git-receive-pack to external owner ${owner} is blocked`,
            }),
          )
        }
        return Effect.map(config.appTokenProvider.getInstallationTokenForOwner(owner), (appToken) =>
          makeProxyDecision.Forward({
            headers: withInjectedHeader({
              headerName: 'authorization',
              headers: context.request.headers,
              headerValue: basicAuthHeader(appToken),
              stripHeaders: headersToStrip,
            }),
          }),
        )
      },
      UploadPack: () =>
        Effect.gen(function* () {
          const secrets = yield* SecretStore
          const readToken = yield* secrets.get('GITHUB_READ_ALL_TOKEN')
          return makeProxyDecision.Forward({
            headers: withInjectedHeader({
              headerName: 'authorization',
              headers: context.request.headers,
              headerValue: basicAuthHeader(readToken),
              stripHeaders: headersToStrip,
            }),
          })
        }),
    }),
  )
}

const resolveGraphQLMutationOwner = (
  bodyBytes: Uint8Array,
  config: GitHubProxyConfig,
): Effect.Effect<string, ProxyError, SecretStore> =>
  Effect.gen(function* () {
    const hint = yield* extractGraphQLTargetHint(bodyBytes)
    const resolvedOwner = yield* Match.value(hint).pipe(
      Match.tagsExhaustive({
        NodeId: ({ nodeId }) =>
          Effect.gen(function* () {
            if (Predicate.isNullish(config.resolveGraphQLNodeOwner)) {
              return Option.none<string>()
            }
            const secrets = yield* SecretStore
            const readToken = yield* secrets.get('GITHUB_READ_ALL_TOKEN')
            return yield* config.resolveGraphQLNodeOwner(nodeId, readToken)
          }),
        Owner: ({ owner }) => Effect.succeed(Option.some(owner)),
        Unknown: () => Effect.succeed(Option.none<string>()),
      }),
    )
    if (Option.isNone(resolvedOwner)) {
      return yield* Effect.fail(
        makeDomainProxyError.ProxyForbidden({
          reason: 'Could not determine target owner for GitHub GraphQL mutation',
        }),
      )
    }
    if (!isAllowedGitHubOwner(resolvedOwner.value, config.allowedOwners)) {
      return yield* Effect.fail(
        makeDomainProxyError.ProxyForbidden({
          reason: `GitHub GraphQL mutation to external owner ${resolvedOwner.value} is blocked`,
        }),
      )
    }
    return resolvedOwner.value
  })

const authorizeGraphQL = (
  context: ProxyRequestContext,
  config: GitHubProxyConfig,
  headersToStrip: string[],
): Effect.Effect<ProxyDecision, ProxyError, SecretStore> =>
  Effect.gen(function* () {
    const rawBuffer = yield* context.request.arrayBuffer.pipe(
      Effect.orElseSucceed(() => new ArrayBuffer(emptyBufferLength)),
    )
    const bodyBytes = new Uint8Array(rawBuffer)
    const classification = yield* classifyGraphQLPayload(bodyBytes)
    const token = yield* Match.value(classification).pipe(
      Match.tagsExhaustive({
        PureReadQuery: () =>
          Effect.gen(function* () {
            const secrets = yield* SecretStore
            return yield* secrets.get('GITHUB_READ_ALL_TOKEN')
          }),
        RequiresAppToken: () =>
          Effect.gen(function* () {
            const owner = yield* resolveGraphQLMutationOwner(bodyBytes, config)
            return yield* config.appTokenProvider.getInstallationTokenForOwner(owner)
          }),
      }),
    )
    return makeProxyDecision.Forward({
      bodyOverride: bodyBytes,
      headers: withInjectedHeader({
        headerName: 'authorization',
        headers: context.request.headers,
        headerValue: bearerAuthHeader(token),
        stripHeaders: headersToStrip,
      }),
    })
  })

const authorizeRest = (
  context: ProxyRequestContext,
  config: GitHubProxyConfig,
  headersToStrip: string[],
): Effect.Effect<ProxyDecision, ProxyError, SecretStore> => {
  const method = String.toUpperCase(context.request.method)
  if (isReadMethod(method)) {
    return Effect.gen(function* () {
      const secrets = yield* SecretStore
      const readToken = yield* secrets.get('GITHUB_READ_ALL_TOKEN')
      return makeProxyDecision.Forward({
        headers: withInjectedHeader({
          headerName: 'authorization',
          headers: context.request.headers,
          headerValue: bearerAuthHeader(readToken),
          stripHeaders: headersToStrip,
        }),
      })
    })
  }
  if (isWriteMethod(method)) {
    const targetOwner = extractAllowedRestWriteOwner(context.targetUrl.pathname, config)
    if (Option.isNone(targetOwner)) {
      return Effect.fail(
        makeDomainProxyError.ProxyForbidden({
          reason: `Write request to external GitHub path ${context.targetUrl.pathname} is blocked`,
        }),
      )
    }
    return Effect.map(config.appTokenProvider.getInstallationTokenForOwner(targetOwner.value), (appToken) =>
      makeProxyDecision.Forward({
        headers: withInjectedHeader({
          headerName: 'authorization',
          headers: context.request.headers,
          headerValue: bearerAuthHeader(appToken),
          stripHeaders: headersToStrip,
        }),
      }),
    )
  }
  return Effect.fail(
    makeDomainProxyError.ProxyForbidden({
      reason: `Unsupported HTTP method ${method} for ${context.targetUrl.hostname}`,
    }),
  )
}

export const makeGitHubProxy = (config: GitHubProxyConfig): ProxyHandler => ({
  authorize: (context) =>
    Effect.gen(function* () {
      const host = String.toLowerCase(context.targetUrl.hostname)
      const method = String.toUpperCase(context.request.method)
      const headersToStrip = stripAgentMarker(config)

      if (yield* shouldBypassForHumanBrowser(context, config)) {
        return makeProxyDecision.Forward({ headers: context.request.headers })
      }
      if (host === 'github.com') {
        return yield* authorizeGitHttps(context, config, headersToStrip)
      }
      if (host === 'api.github.com' && method === 'POST' && context.targetUrl.pathname === '/graphql') {
        return yield* authorizeGraphQL(context, config, headersToStrip)
      }
      return yield* authorizeRest(context, config, headersToStrip)
    }),
  matches: ({ targetUrl }) => {
    const host = String.toLowerCase(targetUrl.hostname)
    return Array.some(githubHosts, (allowed) => allowed === host)
  },
  name: 'github',
})
