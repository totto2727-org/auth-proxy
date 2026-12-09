import { Effect, Match, Option, Predicate, Redacted, Schema, String } from 'effect'
import type { Config } from 'effect'
import type { Signature } from 'effect/crypto'
import { Base64 } from 'effect/encoding'
import { HttpBody, HttpClient, HttpClientRequest, HttpClientResponse, HttpRouter, HttpServerRequest } from 'effect/http'
import type { HttpMethod, HttpServerResponse } from 'effect/http'

import { secretConfig } from './config.ts'
import { GitHubAppTokenProvider } from './github-app.ts'
import { isAllowedGitHubOwner } from './github-owner.ts'
import { classifyGraphQLPayload, extractGraphQLTargetHint } from './graphql.ts'
import { AuthProxyPolicy } from './policy.ts'
import { forwardWithInjectedHeader, makeDomainProxyError, routesForMethods, SafePathSegment } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'
import type { UpstreamError, UpstreamTransport } from './upstream.ts'

const emptyBufferLength = 0
const restWriteMethods: HttpMethod.HttpMethod[] = ['POST', 'PUT', 'PATCH', 'DELETE']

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

const OwnerPathParams = Schema.Struct({
  owner: SafePathSegment,
})

const RepoWritePathParams = Schema.Struct({
  owner: SafePathSegment,
  repo: SafePathSegment,
})

const GitInfoRefsParams = Schema.Struct({
  owner: SafePathSegment,
  repo: SafePathSegment,
  service: Schema.optional(Schema.String),
})

const decodeOwnerPathParams = HttpRouter.schemaPathParams(OwnerPathParams)
const decodeRepoWritePathParams = HttpRouter.schemaPathParams(RepoWritePathParams)
const decodeGitInfoRefsParams = HttpRouter.schemaParams(GitInfoRefsParams)

const basicAuthHeader = (token: Redacted.Redacted): string =>
  `Basic ${Base64.encode(`x-access-token:${Redacted.value(token)}`)}`

const bearerAuthHeader = (token: Redacted.Redacted): string => `Bearer ${Redacted.value(token)}`

const ensureAllowedOwner = (owner: string, reason: string): Effect.Effect<void, DomainProxyError, AuthProxyPolicy> =>
  Effect.gen(function* () {
    const policy = yield* AuthProxyPolicy
    if (!isAllowedGitHubOwner(owner, policy.githubAllowedOwners)) {
      yield* Effect.fail(makeDomainProxyError.ProxyForbidden({ reason }))
    }
  })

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

const resolveGraphQLMutationOwner = (
  bodyBytes: Uint8Array,
): Effect.Effect<string, Config.ConfigError | DomainProxyError, AuthProxyPolicy | HttpClient.HttpClient> =>
  Effect.gen(function* () {
    const policy = yield* AuthProxyPolicy
    const hint = yield* extractGraphQLTargetHint(bodyBytes)
    const resolvedOwner = yield* Match.value(hint).pipe(
      Match.tagsExhaustive({
        NodeId: ({ nodeId }) =>
          Effect.gen(function* () {
            const readToken = yield* secretConfig('GH_READ_ALL_TOKEN')
            return yield* resolveGraphQLNodeOwner(nodeId, readToken, policy.githubApiBaseUrl)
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
    yield* ensureAllowedOwner(
      resolvedOwner.value,
      `GitHub GraphQL mutation to external owner ${resolvedOwner.value} is blocked`,
    )
    return resolvedOwner.value
  })

const forwardGitRead = Effect.gen(function* () {
  const readToken = yield* secretConfig('GH_READ_ALL_TOKEN')
  return yield* forwardWithInjectedHeader({
    headerName: 'authorization',
    headerValue: basicAuthHeader(readToken),
  })
})

const forwardGitReceivePack = (
  owner: string,
): Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  DomainProxyError | UpstreamError,
  | AuthProxyPolicy
  | GitHubAppTokenProvider
  | HttpServerRequest.HttpServerRequest
  | Signature.Signature
  | UpstreamTransport
> =>
  Effect.gen(function* () {
    yield* ensureAllowedOwner(owner, `git-receive-pack to external owner ${owner} is blocked`)
    const appTokenProvider = yield* GitHubAppTokenProvider
    const appToken = yield* appTokenProvider.getInstallationTokenForOwner(owner)
    return yield* forwardWithInjectedHeader({
      headerName: 'authorization',
      headerValue: basicAuthHeader(appToken),
    })
  })

const forwardRestRead = Effect.gen(function* () {
  const readToken = yield* secretConfig('GH_READ_ALL_TOKEN')
  return yield* forwardWithInjectedHeader({
    headerName: 'authorization',
    headerValue: bearerAuthHeader(readToken),
  })
})

const forwardRestWriteForOwner = (
  owner: string,
): Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  DomainProxyError | UpstreamError,
  | AuthProxyPolicy
  | GitHubAppTokenProvider
  | HttpServerRequest.HttpServerRequest
  | Signature.Signature
  | UpstreamTransport
> =>
  Effect.gen(function* () {
    const request = yield* HttpServerRequest.HttpServerRequest
    yield* ensureAllowedOwner(owner, `Write request to external GitHub path ${request.url} is blocked`)
    const appTokenProvider = yield* GitHubAppTokenProvider
    const appToken = yield* appTokenProvider.getInstallationTokenForOwner(owner)
    return yield* forwardWithInjectedHeader({
      headerName: 'authorization',
      headerValue: bearerAuthHeader(appToken),
    })
  })

const authorizeGraphQL = Effect.gen(function* () {
  const request = yield* HttpServerRequest.HttpServerRequest
  const rawBuffer = yield* request.arrayBuffer.pipe(Effect.orElseSucceed(() => new ArrayBuffer(emptyBufferLength)))
  const bodyBytes = new Uint8Array(rawBuffer)
  const classification = yield* classifyGraphQLPayload(bodyBytes)
  const token = yield* Match.value(classification).pipe(
    Match.tagsExhaustive({
      PureReadQuery: () => secretConfig('GH_READ_ALL_TOKEN'),
      RequiresAppToken: () =>
        Effect.gen(function* () {
          const owner = yield* resolveGraphQLMutationOwner(bodyBytes)
          const appTokenProvider = yield* GitHubAppTokenProvider
          return yield* appTokenProvider.getInstallationTokenForOwner(owner)
        }),
    }),
  )
  return yield* forwardWithInjectedHeader({
    bodyOverride: bodyBytes,
    headerName: 'authorization',
    headerValue: bearerAuthHeader(token),
  })
})

export const githubDotComRoutes = [
  HttpRouter.route(
    'GET',
    '/:owner/:repo/info/refs',
    Effect.gen(function* () {
      const { owner, service } = yield* decodeGitInfoRefsParams
      return service === 'git-receive-pack' ? yield* forwardGitReceivePack(owner) : yield* forwardGitRead
    }),
  ),
  HttpRouter.route(
    'POST',
    '/:owner/:repo/git-receive-pack',
    Effect.gen(function* () {
      const { owner } = yield* decodeRepoWritePathParams
      return yield* forwardGitReceivePack(owner)
    }),
  ),
  HttpRouter.route(
    'POST',
    '/:owner/:repo/git-upload-pack',
    Effect.gen(function* () {
      yield* decodeRepoWritePathParams
      return yield* forwardGitRead
    }),
  ),
  HttpRouter.route('GET', '/*', forwardGitRead),
]

export const githubUploadsRoutes = [
  ...routesForMethods(
    restWriteMethods,
    '/repos/:owner/:repo/*',
    Effect.gen(function* () {
      const { owner } = yield* decodeRepoWritePathParams
      return yield* forwardRestWriteForOwner(owner)
    }),
  ),
  HttpRouter.route('GET', '/*', forwardRestRead),
]

export const githubApiRoutes = [
  HttpRouter.route('POST', '/graphql', authorizeGraphQL),
  ...githubUploadsRoutes,
  ...routesForMethods(
    restWriteMethods,
    '/orgs/:owner/*',
    Effect.gen(function* () {
      const { owner } = yield* decodeOwnerPathParams
      return yield* forwardRestWriteForOwner(owner)
    }),
  ),
]
