import { Array, Effect, Match, Option, Predicate, Redacted, Schema, String } from 'effect'
import type { Signature } from 'effect/crypto'
import { Base64 } from 'effect/encoding'
import { HttpBody, HttpClient, HttpClientRequest, HttpClientResponse, HttpRouter, HttpServerRequest } from 'effect/http'
import type { HttpMethod, HttpServerResponse } from 'effect/http'

import { GitHubAppTokenProvider } from './github-app.ts'
import { GitHubCredentials } from './github-credentials.ts'
import { isAllowedGitHubOwner } from './github-owner.ts'
import { classifyGraphQLPayload, extractGraphQLTargetHints } from './graphql.ts'
import { AuthProxyPolicy } from './policy.ts'
import {
  assertSafeEncodedPath,
  forwardWithInjectedHeader,
  makeDomainProxyError,
  resolveTargetUrl,
  routesForMethods,
} from './proxy.ts'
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
  owner: Schema.NonEmptyString,
})

const GitInfoRefsParams = Schema.Struct({
  owner: Schema.NonEmptyString,
  service: Schema.optional(Schema.String),
})

const decodeOwnerPathParams = HttpRouter.schemaPathParams(OwnerPathParams)
const decodeGitInfoRefsParams = HttpRouter.schemaParams(GitInfoRefsParams)

const basicAuthHeader = (token: Redacted.Redacted): string =>
  `Basic ${Base64.encode(`x-access-token:${Redacted.value(token)}`)}`

const bearerAuthHeader = (token: Redacted.Redacted): string => `Bearer ${Redacted.value(token)}`

const assertSafeRequestPath: Effect.Effect<void, DomainProxyError, HttpServerRequest.HttpServerRequest> = Effect.gen(
  function* () {
    const request = yield* HttpServerRequest.HttpServerRequest
    const targetUrl = resolveTargetUrl(request)
    if (Option.isNone(targetUrl)) {
      yield* Effect.fail(makeDomainProxyError.ProxyConfigInvalid({ reason: 'Missing target URL' }))
      return
    }
    yield* assertSafeEncodedPath(targetUrl.value.pathname)
  },
)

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
    return Predicate.isString(resolved) && !String.isEmpty(resolved)
      ? Option.some(String.toLowerCase(String.trim(resolved)))
      : Option.none()
  })

const publicReadonlyToken: Effect.Effect<Redacted.Redacted, DomainProxyError, GitHubCredentials> = Effect.gen(
  function* () {
    const credentials = yield* GitHubCredentials
    return yield* credentials.publicReadonlyToken
  },
)

const resolveGraphQLMutationOwner = (
  bodyBytes: Uint8Array,
): Effect.Effect<string, DomainProxyError, AuthProxyPolicy | GitHubCredentials | HttpClient.HttpClient> =>
  Effect.gen(function* () {
    const policy = yield* AuthProxyPolicy
    const hints = yield* extractGraphQLTargetHints(bodyBytes)
    const owners = new Set<string>(hints.owners)

    if (Array.isReadonlyArrayNonEmpty(hints.nodeIds)) {
      const readToken = yield* publicReadonlyToken
      const resolvedNodeOwners = yield* Effect.forEach(hints.nodeIds, (nodeId) =>
        resolveGraphQLNodeOwner(nodeId, readToken, policy.githubApiBaseUrl).pipe(
          Effect.flatMap((resolved) =>
            Option.isSome(resolved)
              ? Effect.succeed(resolved.value)
              : Effect.fail(
                  makeDomainProxyError.ProxyForbidden({
                    reason: 'Could not determine target owner for GitHub GraphQL mutation node',
                  }),
                ),
          ),
        ),
      )
      resolvedNodeOwners.forEach((resolvedOwner) => {
        owners.add(resolvedOwner)
      })
    }

    const [singleOwner, ...extraOwners] = [...owners]
    if (Predicate.isNullish(singleOwner)) {
      return yield* Effect.fail(
        makeDomainProxyError.ProxyForbidden({
          reason: 'Could not determine target owner for GitHub GraphQL mutation',
        }),
      )
    }
    if (Array.isReadonlyArrayNonEmpty(extraOwners)) {
      return yield* Effect.fail(
        makeDomainProxyError.ProxyForbidden({
          reason: 'GitHub GraphQL mutation targeting multiple owners is blocked',
        }),
      )
    }

    yield* ensureAllowedOwner(singleOwner, `GitHub GraphQL mutation to external owner ${singleOwner} is blocked`)
    return singleOwner
  })

/*
 * Reads use the GitHub App installation token when the owner is allowed and has the App installed, so private
 * repositories of every allowed owner are readable. Other owners (external or without an installation) use
 * `GH_PUBLIC_READONLY_TOKEN`. The proxy does not retry with the other token when the upstream returns 403 or 404.
 */
const selectReadTokenForOwner = (
  owner: string,
): Effect.Effect<
  Redacted.Redacted,
  DomainProxyError,
  GitHubAppTokenProvider | GitHubCredentials | Signature.Signature
> =>
  Effect.gen(function* () {
    const appTokenProvider = yield* GitHubAppTokenProvider
    const appToken = yield* appTokenProvider.findInstallationTokenForOwner(owner)
    return Option.isSome(appToken) ? appToken.value : yield* publicReadonlyToken
  })

const forwardGitRead = Effect.gen(function* () {
  yield* assertSafeRequestPath
  const readToken = yield* publicReadonlyToken
  return yield* forwardWithInjectedHeader({
    headerName: 'authorization',
    headerValue: basicAuthHeader(readToken),
  })
})

const forwardGitReadForOwner = (
  owner: string,
): Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  DomainProxyError | UpstreamError,
  | GitHubAppTokenProvider
  | GitHubCredentials
  | HttpServerRequest.HttpServerRequest
  | Signature.Signature
  | UpstreamTransport
> =>
  Effect.gen(function* () {
    yield* assertSafeRequestPath
    const readToken = yield* selectReadTokenForOwner(owner)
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
  | GitHubCredentials
  | HttpServerRequest.HttpServerRequest
  | Signature.Signature
  | UpstreamTransport
> =>
  Effect.gen(function* () {
    yield* assertSafeRequestPath
    yield* ensureAllowedOwner(owner, `git-receive-pack to external owner ${owner} is blocked`)
    const appTokenProvider = yield* GitHubAppTokenProvider
    const appToken = yield* appTokenProvider.getInstallationTokenForOwner(owner)
    return yield* forwardWithInjectedHeader({
      headerName: 'authorization',
      headerValue: basicAuthHeader(appToken),
    })
  })

const forwardRestRead = Effect.gen(function* () {
  yield* assertSafeRequestPath
  const readToken = yield* publicReadonlyToken
  return yield* forwardWithInjectedHeader({
    headerName: 'authorization',
    headerValue: bearerAuthHeader(readToken),
  })
})

const forwardRestReadForOwnerPath = Effect.gen(function* () {
  yield* assertSafeRequestPath
  const { owner } = yield* decodeOwnerPathParams
  const readToken = yield* selectReadTokenForOwner(owner)
  return yield* forwardWithInjectedHeader({
    headerName: 'authorization',
    headerValue: bearerAuthHeader(readToken),
  })
})

const selectGraphQLReadToken = (
  bodyBytes: Uint8Array,
): Effect.Effect<
  Redacted.Redacted,
  DomainProxyError,
  GitHubAppTokenProvider | GitHubCredentials | Signature.Signature
> =>
  Effect.gen(function* () {
    const hints = yield* extractGraphQLTargetHints(bodyBytes)
    /*
     * Only a query targeting a single explicit owner (without unresolved node IDs or mixed owners) selects the App
     * token. Cross-owner queries, external owners, and node-ID lookups fall back to `GH_PUBLIC_READONLY_TOKEN`.
     */
    const [singleOwner, ...extraOwners] = hints.owners
    if (
      Array.isReadonlyArrayEmpty(hints.nodeIds) &&
      Predicate.isNotNullish(singleOwner) &&
      Array.isReadonlyArrayEmpty(extraOwners)
    ) {
      return yield* selectReadTokenForOwner(singleOwner)
    }
    return yield* publicReadonlyToken
  })

const forwardRestWriteForOwner = (
  owner: string,
): Effect.Effect<
  HttpServerResponse.HttpServerResponse,
  DomainProxyError | UpstreamError,
  | AuthProxyPolicy
  | GitHubAppTokenProvider
  | GitHubCredentials
  | HttpServerRequest.HttpServerRequest
  | Signature.Signature
  | UpstreamTransport
> =>
  Effect.gen(function* () {
    yield* assertSafeRequestPath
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
  yield* assertSafeRequestPath
  const request = yield* HttpServerRequest.HttpServerRequest
  const rawBuffer = yield* request.arrayBuffer.pipe(Effect.orElseSucceed(() => new ArrayBuffer(emptyBufferLength)))
  const bodyBytes = new Uint8Array(rawBuffer)
  const classification = yield* classifyGraphQLPayload(bodyBytes)
  const token = yield* Match.value(classification).pipe(
    Match.tagsExhaustive({
      PureReadQuery: () => selectGraphQLReadToken(bodyBytes),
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
      return service === 'git-receive-pack' ? yield* forwardGitReceivePack(owner) : yield* forwardGitReadForOwner(owner)
    }),
  ),
  HttpRouter.route(
    'POST',
    '/:owner/:repo/git-receive-pack',
    Effect.gen(function* () {
      const { owner } = yield* decodeOwnerPathParams
      return yield* forwardGitReceivePack(owner)
    }),
  ),
  HttpRouter.route(
    'POST',
    '/:owner/:repo/git-upload-pack',
    Effect.gen(function* () {
      const { owner } = yield* decodeOwnerPathParams
      return yield* forwardGitReadForOwner(owner)
    }),
  ),
  HttpRouter.route('GET', '/*', forwardGitRead),
]

export const githubUploadsRoutes = [
  ...routesForMethods(
    restWriteMethods,
    '/repos/:owner/:repo/*',
    Effect.gen(function* () {
      const { owner } = yield* decodeOwnerPathParams
      return yield* forwardRestWriteForOwner(owner)
    }),
  ),
  HttpRouter.route('GET', '/repos/:owner/:repo', forwardRestReadForOwnerPath),
  HttpRouter.route('GET', '/repos/:owner/:repo/*', forwardRestReadForOwnerPath),
  HttpRouter.route('GET', '/*', forwardRestRead),
]

export const githubApiRoutes = [
  HttpRouter.route('POST', '/graphql', authorizeGraphQL),
  HttpRouter.route('GET', '/orgs/:owner', forwardRestReadForOwnerPath),
  HttpRouter.route('GET', '/orgs/:owner/*', forwardRestReadForOwnerPath),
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
