import { Array, Data, Effect, Match, Option, Predicate, Redacted, Schema, String } from 'effect'
import { Base64 } from 'effect/encoding'
import { HttpBody, HttpClient, HttpClientRequest, HttpClientResponse } from 'effect/http'

import { secretConfig } from './config.ts'
import { GitHubAppTokenProvider } from './github-app.ts'
import { defaultGitHubAllowedOwners, isAllowedGitHubOwner } from './github-owner.ts'
import { classifyGraphQLPayload, extractGraphQLTargetHint } from './graphql.ts'
import { makeDomainProxyError, makeProxyDecision, withInjectedHeader } from './proxy.ts'
import type { ProxyDecision, ProxyError, ProxyHandler, ProxyRequestContext } from './proxy.ts'

export interface GitHubProxyOptions {
  allowedOwners?: string[] | undefined
  apiBaseUrl?: string | undefined
}

const githubHosts: string[] = ['github.com', 'api.github.com', 'uploads.github.com']
const stripAuthorizationHeaders: string[] = ['authorization']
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

const decodeNodeOwnerResponse = HttpClientResponse.schemaBodyJson(NodeOwnerPayload)

const resolveGraphQLNodeOwner = (
  nodeId: string,
  readToken: Redacted.Redacted,
  apiBaseUrl: string,
): Effect.Effect<Option.Option<string>, never, HttpClient.HttpClient> =>
  Effect.gen(function* () {
    const httpClient = yield* HttpClient.HttpClient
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
    const decodedOption = yield* httpClient
      .execute(request)
      .pipe(Effect.flatMap(HttpClientResponse.filterStatusOk), Effect.flatMap(decodeNodeOwnerResponse), Effect.option)
    const node = Option.isSome(decodedOption) ? decodedOption.value.data?.node : undefined
    const resolved = node?.repository?.owner.login ?? node?.owner?.login ?? node?.login
    return Predicate.isString(resolved) && !String.isEmpty(resolved) ? Option.some(resolved) : Option.none()
  })

const isReadMethod = (method: string): boolean => method === 'GET' || method === 'HEAD'

const isWriteMethod = (method: string): boolean =>
  method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE'

const pathSegments = (pathname: string): string[] =>
  Array.filter(String.split('/')(pathname), (segment) => !String.isEmpty(segment))

const extractAllowedRestWriteOwner = (pathname: string, allowedOwners: string[]): Option.Option<string> => {
  const segments = pathSegments(pathname)
  const first = Array.get(segments, firstSegmentIndex)
  const second = Array.get(segments, secondSegmentIndex)
  if (Option.isNone(first) || Option.isNone(second)) {
    return Option.none()
  }
  if (first.value === 'repos') {
    const third = Array.get(segments, thirdSegmentIndex)
    return Option.isSome(third) && isAllowedGitHubOwner(second.value, allowedOwners)
      ? Option.some(second.value)
      : Option.none()
  }
  if (first.value === 'orgs') {
    return isAllowedGitHubOwner(second.value, allowedOwners) ? Option.some(second.value) : Option.none()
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

const authorizeGitHttps = (
  context: ProxyRequestContext,
  allowedOwners: string[],
): Effect.Effect<ProxyDecision, ProxyError, GitHubAppTokenProvider> => {
  const method = String.toUpperCase(context.request.method)
  return Match.value(classifyGitHttps(method, context.targetUrl)).pipe(
    Match.tagsExhaustive({
      Other: () => {
        if (isReadMethod(method)) {
          return Effect.gen(function* () {
            const readToken = yield* secretConfig('GH_READ_ALL_TOKEN')
            return makeProxyDecision.Forward({
              headers: withInjectedHeader({
                headerName: 'authorization',
                headers: context.request.headers,
                headerValue: basicAuthHeader(readToken),
                stripHeaders: stripAuthorizationHeaders,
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
      ReceivePack: ({ owner }) => {
        if (!isAllowedGitHubOwner(owner, allowedOwners)) {
          return Effect.fail(
            makeDomainProxyError.ProxyForbidden({
              reason: `git-receive-pack to external owner ${owner} is blocked`,
            }),
          )
        }
        return Effect.gen(function* () {
          const appTokenProvider = yield* GitHubAppTokenProvider
          const appToken = yield* appTokenProvider.getInstallationTokenForOwner(owner)
          return makeProxyDecision.Forward({
            headers: withInjectedHeader({
              headerName: 'authorization',
              headers: context.request.headers,
              headerValue: basicAuthHeader(appToken),
              stripHeaders: stripAuthorizationHeaders,
            }),
          })
        })
      },
      UploadPack: () =>
        Effect.gen(function* () {
          const readToken = yield* secretConfig('GH_READ_ALL_TOKEN')
          return makeProxyDecision.Forward({
            headers: withInjectedHeader({
              headerName: 'authorization',
              headers: context.request.headers,
              headerValue: basicAuthHeader(readToken),
              stripHeaders: stripAuthorizationHeaders,
            }),
          })
        }),
    }),
  )
}

const resolveGraphQLMutationOwner = (
  bodyBytes: Uint8Array,
  allowedOwners: string[],
  apiBaseUrl: string,
): Effect.Effect<string, ProxyError, HttpClient.HttpClient> =>
  Effect.gen(function* () {
    const hint = yield* extractGraphQLTargetHint(bodyBytes)
    const resolvedOwner = yield* Match.value(hint).pipe(
      Match.tagsExhaustive({
        NodeId: ({ nodeId }) =>
          Effect.gen(function* () {
            const readToken = yield* secretConfig('GH_READ_ALL_TOKEN')
            return yield* resolveGraphQLNodeOwner(nodeId, readToken, apiBaseUrl)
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
    if (!isAllowedGitHubOwner(resolvedOwner.value, allowedOwners)) {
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
  allowedOwners: string[],
  apiBaseUrl: string,
): Effect.Effect<ProxyDecision, ProxyError, GitHubAppTokenProvider | HttpClient.HttpClient> =>
  Effect.gen(function* () {
    const rawBuffer = yield* context.request.arrayBuffer.pipe(
      Effect.orElseSucceed(() => new ArrayBuffer(emptyBufferLength)),
    )
    const bodyBytes = new Uint8Array(rawBuffer)
    const classification = yield* classifyGraphQLPayload(bodyBytes)
    const token = yield* Match.value(classification).pipe(
      Match.tagsExhaustive({
        PureReadQuery: () => secretConfig('GH_READ_ALL_TOKEN'),
        RequiresAppToken: () =>
          Effect.gen(function* () {
            const owner = yield* resolveGraphQLMutationOwner(bodyBytes, allowedOwners, apiBaseUrl)
            const appTokenProvider = yield* GitHubAppTokenProvider
            return yield* appTokenProvider.getInstallationTokenForOwner(owner)
          }),
      }),
    )
    return makeProxyDecision.Forward({
      bodyOverride: bodyBytes,
      headers: withInjectedHeader({
        headerName: 'authorization',
        headers: context.request.headers,
        headerValue: bearerAuthHeader(token),
        stripHeaders: stripAuthorizationHeaders,
      }),
    })
  })

const authorizeRest = (
  context: ProxyRequestContext,
  allowedOwners: string[],
): Effect.Effect<ProxyDecision, ProxyError, GitHubAppTokenProvider> => {
  const method = String.toUpperCase(context.request.method)
  if (isReadMethod(method)) {
    return Effect.gen(function* () {
      const readToken = yield* secretConfig('GH_READ_ALL_TOKEN')
      return makeProxyDecision.Forward({
        headers: withInjectedHeader({
          headerName: 'authorization',
          headers: context.request.headers,
          headerValue: bearerAuthHeader(readToken),
          stripHeaders: stripAuthorizationHeaders,
        }),
      })
    })
  }
  if (isWriteMethod(method)) {
    const targetOwner = extractAllowedRestWriteOwner(context.targetUrl.pathname, allowedOwners)
    if (Option.isNone(targetOwner)) {
      return Effect.fail(
        makeDomainProxyError.ProxyForbidden({
          reason: `Write request to external GitHub path ${context.targetUrl.pathname} is blocked`,
        }),
      )
    }
    return Effect.gen(function* () {
      const appTokenProvider = yield* GitHubAppTokenProvider
      const appToken = yield* appTokenProvider.getInstallationTokenForOwner(targetOwner.value)
      return makeProxyDecision.Forward({
        headers: withInjectedHeader({
          headerName: 'authorization',
          headers: context.request.headers,
          headerValue: bearerAuthHeader(appToken),
          stripHeaders: stripAuthorizationHeaders,
        }),
      })
    })
  }
  return Effect.fail(
    makeDomainProxyError.ProxyForbidden({
      reason: `Unsupported HTTP method ${method} for ${context.targetUrl.hostname}`,
    }),
  )
}

export const makeGitHubProxy = (
  options?: GitHubProxyOptions,
): ProxyHandler<GitHubAppTokenProvider | HttpClient.HttpClient> => {
  const allowedOwners = options?.allowedOwners ?? defaultGitHubAllowedOwners
  const apiBaseUrl = options?.apiBaseUrl ?? 'https://api.github.com'

  return {
    authorize: (context) =>
      Effect.gen(function* () {
        const host = String.toLowerCase(context.targetUrl.hostname)
        const method = String.toUpperCase(context.request.method)

        if (host === 'github.com') {
          return yield* authorizeGitHttps(context, allowedOwners)
        }
        if (host === 'api.github.com' && method === 'POST' && context.targetUrl.pathname === '/graphql') {
          return yield* authorizeGraphQL(context, allowedOwners, apiBaseUrl)
        }
        return yield* authorizeRest(context, allowedOwners)
      }),
    matches: ({ targetUrl }) => {
      const host = String.toLowerCase(targetUrl.hostname)
      return Array.some(githubHosts, (allowed) => allowed === host)
    },
    name: 'github',
  }
}
