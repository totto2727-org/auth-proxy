import { describe, expect, it } from '@effect/vitest'
import { Effect, Ref } from 'effect'
import { HttpClientRequest } from 'effect/http'

import {
  appInstallationToken,
  expectedBasic,
  invokeProxyHandler,
  makeGitHubTestHandler,
  makeInstalledOwnersAppTokenLayer,
} from '#tests/proxy-harness.ts'

import { httpStatusForbidden, httpStatusOk } from './http-status.ts'

const installedOwnersHandler = makeGitHubTestHandler(makeInstalledOwnersAppTokenLayer(['totto2727-org']))

const githubGraphQLRequest = (body: Record<string, unknown>): HttpClientRequest.HttpClientRequest =>
  HttpClientRequest.post('https://api.github.com/graphql').pipe(
    HttpClientRequest.bodyText(JSON.stringify(body), 'application/json'),
  )

const repositoryQuery = 'query($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { name } }'

describe('github REST read token selection', () => {
  it.effect(
    'uses the App token for REST reads to allowed owners with an installation and public read-only otherwise',
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const { captured, handler } = yield* installedOwnersHandler
          const requests = [
            HttpClientRequest.get('https://api.github.com/repos/totto2727-org/auth-proxy'),
            HttpClientRequest.get('https://api.github.com/repos/totto2727-org/auth-proxy/actions/runs?per_page=1'),
            HttpClientRequest.head('https://api.github.com/repos/totto2727-org/auth-proxy/commits/main/status'),
            HttpClientRequest.get('https://api.github.com/orgs/totto2727-org'),
            HttpClientRequest.get('https://api.github.com/orgs/totto2727-org/repos'),
            HttpClientRequest.get('https://uploads.github.com/repos/totto2727-org/auth-proxy/releases/assets/1'),
            HttpClientRequest.get('https://api.github.com/repos/totto2727-dotfiles/nix'),
            HttpClientRequest.get('https://api.github.com/orgs/totto2727-dotfiles/repos'),
            HttpClientRequest.get('https://api.github.com/repos/external-org/repo/pulls'),
            HttpClientRequest.get('https://api.github.com/user'),
            HttpClientRequest.get('https://api.github.com/search/repositories?q=org:totto2727-org'),
          ]

          const statuses = yield* Effect.forEach(requests, (request) =>
            invokeProxyHandler(handler, request).pipe(Effect.map((response) => response.status)),
          )
          const forwarded = yield* Ref.get(captured)

          expect(statuses).toStrictEqual(requests.map(() => httpStatusOk))
          expect(forwarded.map((item) => item.authorization)).toStrictEqual([
            `Bearer ${appInstallationToken}`,
            `Bearer ${appInstallationToken}`,
            `Bearer ${appInstallationToken}`,
            `Bearer ${appInstallationToken}`,
            `Bearer ${appInstallationToken}`,
            `Bearer ${appInstallationToken}`,
            'Bearer ghp_public_readonly_token',
            'Bearer ghp_public_readonly_token',
            'Bearer ghp_public_readonly_token',
            'Bearer ghp_public_readonly_token',
            'Bearer ghp_public_readonly_token',
          ])
        }),
      ),
  )
})

describe('github git read token selection', () => {
  it.effect(
    'uses the App token for git upload-pack reads to installed allowed owners and public read-only otherwise',
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const { captured, handler } = yield* installedOwnersHandler
          const requests = [
            HttpClientRequest.get('https://github.com/totto2727-org/auth-proxy.git/info/refs?service=git-upload-pack'),
            HttpClientRequest.post('https://github.com/totto2727-org/auth-proxy.git/git-upload-pack').pipe(
              HttpClientRequest.bodyText('want-allowed'),
            ),
            HttpClientRequest.get('https://github.com/totto2727-dotfiles/nix.git/info/refs?service=git-upload-pack'),
            HttpClientRequest.post('https://github.com/totto2727-dotfiles/nix.git/git-upload-pack').pipe(
              HttpClientRequest.bodyText('want-uninstalled'),
            ),
            HttpClientRequest.post('https://github.com/torvalds/linux.git/git-upload-pack').pipe(
              HttpClientRequest.bodyText('want-external'),
            ),
            HttpClientRequest.get('https://github.com/totto2727-org/auth-proxy/archive/refs/heads/main.tar.gz'),
          ]

          const statuses = yield* Effect.forEach(requests, (request) =>
            invokeProxyHandler(handler, request).pipe(Effect.map((response) => response.status)),
          )
          const forwarded = yield* Ref.get(captured)

          expect(statuses).toStrictEqual(requests.map(() => httpStatusOk))
          expect(forwarded.map((item) => item.authorization)).toStrictEqual([
            expectedBasic(appInstallationToken),
            expectedBasic(appInstallationToken),
            expectedBasic('ghp_public_readonly_token'),
            expectedBasic('ghp_public_readonly_token'),
            expectedBasic('ghp_public_readonly_token'),
            expectedBasic('ghp_public_readonly_token'),
          ])
          expect(forwarded.map((item) => item.bodyText)).toStrictEqual([
            '',
            'want-allowed',
            '',
            'want-uninstalled',
            'want-external',
            '',
          ])
        }),
      ),
  )
})

describe('github GraphQL read token selection', () => {
  it.effect('uses the App token for GraphQL queries only when the variables name an installed allowed owner', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { captured, handler } = yield* installedOwnersHandler
        const bodies = [
          { query: repositoryQuery, variables: { name: 'auth-proxy', owner: 'totto2727-org' } },
          { query: repositoryQuery, variables: { name: 'nix', owner: 'totto2727-dotfiles' } },
          { query: repositoryQuery, variables: { name: 'linux', owner: 'torvalds' } },
          { query: 'query { viewer { login } }' },
          { query: 'query($id: ID!) { node(id: $id) { id } }', variables: { id: 'R_allowed_node' } },
        ]

        const statuses = yield* Effect.forEach(bodies, (body) =>
          invokeProxyHandler(handler, githubGraphQLRequest(body)).pipe(Effect.map((response) => response.status)),
        )
        const forwarded = yield* Ref.get(captured)

        expect(statuses).toStrictEqual(bodies.map(() => httpStatusOk))
        expect(forwarded.map((item) => item.authorization)).toStrictEqual([
          `Bearer ${appInstallationToken}`,
          'Bearer ghp_public_readonly_token',
          'Bearer ghp_public_readonly_token',
          'Bearer ghp_public_readonly_token',
          'Bearer ghp_public_readonly_token',
        ])
        expect(forwarded.map((item) => item.bodyText)).toStrictEqual(bodies.map((body) => JSON.stringify(body)))
      }),
    ),
  )
})

describe('github write routing with installations', () => {
  it.effect(
    'keeps write routing on the App token and blocks writes without an installation or to external owners',
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const { captured, handler } = yield* installedOwnersHandler
          const allowedRequests = [
            HttpClientRequest.post('https://api.github.com/repos/totto2727-org/auth-proxy/issues').pipe(
              HttpClientRequest.bodyText('{}', 'application/json'),
            ),
            HttpClientRequest.post('https://github.com/totto2727-org/auth-proxy.git/git-receive-pack').pipe(
              HttpClientRequest.bodyText('pack'),
            ),
            githubGraphQLRequest({
              query: 'mutation($owner: String!) { createIssue(input: { owner: $owner }) { clientMutationId } }',
              variables: { owner: 'totto2727-org' },
            }),
          ]
          const blockedRequests = [
            HttpClientRequest.post('https://api.github.com/repos/totto2727-dotfiles/nix/issues').pipe(
              HttpClientRequest.bodyText('{}', 'application/json'),
            ),
            HttpClientRequest.post('https://api.github.com/repos/external-org/repo/issues').pipe(
              HttpClientRequest.bodyText('{}', 'application/json'),
            ),
            HttpClientRequest.post('https://github.com/totto2727-dotfiles/nix.git/git-receive-pack').pipe(
              HttpClientRequest.bodyText('pack'),
            ),
          ]

          const allowedStatuses = yield* Effect.forEach(allowedRequests, (request) =>
            invokeProxyHandler(handler, request).pipe(Effect.map((response) => response.status)),
          )
          const blockedStatuses = yield* Effect.forEach(blockedRequests, (request) =>
            invokeProxyHandler(handler, request).pipe(Effect.map((response) => response.status)),
          )
          const forwarded = yield* Ref.get(captured)

          expect(allowedStatuses).toStrictEqual(allowedRequests.map(() => httpStatusOk))
          expect(blockedStatuses).toStrictEqual(blockedRequests.map(() => httpStatusForbidden))
          expect(forwarded.map((item) => item.authorization)).toStrictEqual([
            `Bearer ${appInstallationToken}`,
            expectedBasic(appInstallationToken),
            `Bearer ${appInstallationToken}`,
          ])
        }),
      ),
  )
})
