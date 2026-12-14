import type { GatewayMiddlewareContext, GatewayMiddlewareNext } from '@cloudflare/zt-types'
import { describe, expect, it } from '@effect/vitest'
import { Effect, Layer, Ref } from 'effect'

import {
  appInstallationToken,
  invokeWebHandler,
  makeCloudflareBrowserTestHandler,
  makeContext7TestHandler,
  makeGitHubTestHandler,
  makeMonidTestHandler,
  runPromise,
} from '#tests/proxy-harness.ts'

import { GitHubAppTokenProviderStatic } from './github-app.ts'
import { httpStatusForbidden, httpStatusInternalServerError, httpStatusOk } from './http-status.ts'
import { AuthProxyPolicy, defaultAuthProxyPolicy } from './policy.ts'
import { createProjektorProxyRuntime } from './workers/projektor-runtime.ts'

const longRepoNameLength = 100
const zeroCalls = 0
const httpsPort = 443
const testSourcePort = 50_000

const makeProjektorGatewayContext = (): GatewayMiddlewareContext => ({
  accountId: 'test-account',
  devicePosture: async () => {
    const result = await Promise.resolve({ checks: { passed: [] } })
    return result
  },
  domainCategories: [],
  dstIp: '1.1.1.1',
  dstPort: httpsPort,
  host: 'projektor-api.totto2727.dev',
  identity: async () => {
    const result = await Promise.resolve({ email: 'agent@totto2727.dev' })
    return result
  },
  networkProtocol: 'tcp',
  policyId: '00000000-0000-0000-0000-000000000000',
  srcIp: '10.0.0.1',
  srcPort: testSourcePort,
  uri: 'https://projektor-api.totto2727.dev/v1/issues',
})

describe('http router security hardening', () => {
  it.effect('blocks semicolon smuggling, encoded static paths, HPP, and boundary bypasses across split workers', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const github = yield* makeGitHubTestHandler()
        const cloudflareBrowser = yield* makeCloudflareBrowserTestHandler()

        const blockedGitHubRequests = [
          // Duplicate ?service= HTTP Parameter Pollution
          new Request(
            'https://github.com/torvalds/linux.git/info/refs?service=git-upload-pack&service=git-receive-pack',
          ),
          // Encoded static path segment (FindMyWay.strictConfig disables decodeStaticPath)
          new Request('https://api.github.com/%72epos/totto2727-org/auth-proxy/issues', { method: 'POST' }),
        ]
        const blockedCloudflareRequests = [
          // Semicolon path delimiter smuggling (FindMyWay.strictConfig disables useSemicolonDelimiter)
          new Request('https://browser-api.totto2727.dev/client/v4/accounts/acct-1/browser-rendering;foo/zones', {
            method: 'GET',
          }),
          // Strict segment boundaries (previously vulnerable to includes)
          new Request('https://browser-api.totto2727.dev/client/v4/accounts/acct-1/workers/scripts/browser-rendering', {
            method: 'GET',
          }),
        ]

        const githubStatuses = yield* Effect.forEach(blockedGitHubRequests, (request) =>
          invokeWebHandler(github.handler, request).pipe(Effect.map((response) => response.status)),
        )
        const cloudflareStatuses = yield* Effect.forEach(blockedCloudflareRequests, (request) =>
          invokeWebHandler(cloudflareBrowser.handler, request).pipe(Effect.map((response) => response.status)),
        )

        expect(githubStatuses).toStrictEqual(blockedGitHubRequests.map(() => httpStatusForbidden))
        expect(cloudflareStatuses).toStrictEqual(blockedCloudflareRequests.map(() => httpStatusForbidden))
      }),
    ),
  )

  it.effect('supports >100-char repository names and HEAD fallback to GET routes', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const { handler } = yield* makeGitHubTestHandler()
        const longRepo = `${'a'.repeat(longRepoNameLength)}.git`

        const longUploadPack = yield* invokeWebHandler(
          handler,
          new Request(`https://github.com/totto2727-org/${longRepo}/git-upload-pack`, {
            body: 'want',
            method: 'POST',
          }),
        )
        const headGithub = yield* invokeWebHandler(
          handler,
          new Request('https://github.com/totto2727-org/auth-proxy', { method: 'HEAD' }),
        )
        const headHealth = yield* invokeWebHandler(
          handler,
          new Request('https://auth-proxy-github.internal/_health', { method: 'HEAD' }),
        )

        expect([longUploadPack.status, headGithub.status, headHealth.status]).toStrictEqual([
          httpStatusOk,
          httpStatusOk,
          httpStatusOk,
        ])
      }),
    ),
  )
})

describe('auth proxy policy layer override', () => {
  it.effect('allows overriding GitHub owner rules via AuthProxyPolicy layer', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const customPolicyLayer = Layer.succeed(AuthProxyPolicy, {
          ...defaultAuthProxyPolicy,
          githubAllowedOwners: ['custom-owner'],
        })
        const { captured, handler } = yield* makeGitHubTestHandler(
          GitHubAppTokenProviderStatic(appInstallationToken),
          customPolicyLayer,
        )

        const blockedDefaultOwner = yield* invokeWebHandler(
          handler,
          new Request('https://api.github.com/repos/totto2727-org/auth-proxy/issues', {
            body: '{}',
            method: 'POST',
          }),
        )
        const allowedCustomOwner = yield* invokeWebHandler(
          handler,
          new Request('https://api.github.com/repos/custom-owner/repo/issues', {
            body: '{}',
            method: 'POST',
          }),
        )
        const forwarded = yield* Ref.get(captured)

        expect([blockedDefaultOwner.status, allowedCustomOwner.status]).toStrictEqual([
          httpStatusForbidden,
          httpStatusOk,
        ])
        expect(forwarded.map((item) => item.authorization)).toStrictEqual([`Bearer ${appInstallationToken}`])
      }),
    ),
  )
})

describe('missing or blank credential rejection', () => {
  it.effect('fails with 500 when required secrets or GitHub credentials are missing or blank', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const missingContext7 = yield* makeContext7TestHandler({ CONTEXT7_API_KEY: undefined })
        const blankMonid = yield* makeMonidTestHandler({ MONID_API_KEY: '   ' })
        const blankBrowser = yield* makeCloudflareBrowserTestHandler(undefined, {
          CLOUDFLARE_ACCOUNT_ID: 'acct-1',
          CLOUDFLARE_BROWSER_RUN_TOKEN: '   ',
        })
        const missingGitHubRead = yield* makeGitHubTestHandler(undefined, undefined, {
          GH_PUBLIC_READONLY_TOKEN: '  ',
        })

        const responses = yield* Effect.all([
          invokeWebHandler(missingContext7.handler, new Request('https://context7.com/api/v1/search')),
          invokeWebHandler(blankMonid.handler, new Request('https://api.monid.ai/v1/monitors')),
          invokeWebHandler(
            blankBrowser.handler,
            new Request('https://browser-api.totto2727.dev/client/v4/accounts/acct-1/browser-rendering/markdown', {
              method: 'POST',
            }),
          ),
          invokeWebHandler(missingGitHubRead.handler, new Request('https://github.com/torvalds/linux')),
        ])

        expect(responses.map((response) => response.status)).toStrictEqual(
          responses.map(() => httpStatusInternalServerError),
        )
        expect({
          browser: (yield* Ref.get(blankBrowser.captured)).length,
          context7: (yield* Ref.get(missingContext7.captured)).length,
          github: (yield* Ref.get(missingGitHubRead.captured)).length,
          monid: (yield* Ref.get(blankMonid.captured)).length,
        }).toStrictEqual({
          browser: zeroCalls,
          context7: zeroCalls,
          github: zeroCalls,
          monid: zeroCalls,
        })
      }),
    ),
  )
})

describe('per-request env isolation', () => {
  it.effect('does not cache env across requests on a shared static runtime', () =>
    Effect.scoped(
      Effect.gen(function* () {
        const runtime = createProjektorProxyRuntime()
        yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
        const seenAuths: (string | undefined)[] = []
        const captureNext: GatewayMiddlewareNext = async (forwarded) => {
          seenAuths.push(forwarded.headers.get('authorization') ?? undefined)
          const response = await Promise.resolve(new Response('ok', { status: httpStatusOk }))
          return response
        }

        const first = yield* runPromise(async () => {
          const response = await runtime.handleGateway({
            context: makeProjektorGatewayContext(),
            env: { PROJEKTOR_API_TOKEN: 'token-alpha' },
            next: captureNext,
            request: new Request('https://projektor-api.totto2727.dev/v1/issues'),
          })
          return response
        })
        const second = yield* runPromise(async () => {
          const response = await runtime.handleGateway({
            context: makeProjektorGatewayContext(),
            env: { PROJEKTOR_API_TOKEN: 'token-beta' },
            next: captureNext,
            request: new Request('https://projektor-api.totto2727.dev/v1/issues'),
          })
          return response
        })
        const thirdMissing = yield* runPromise(async () => {
          const response = await runtime.handleGateway({
            context: makeProjektorGatewayContext(),
            env: { PROJEKTOR_API_TOKEN: undefined },
            next: captureNext,
            request: new Request('https://projektor-api.totto2727.dev/v1/issues'),
          })
          return response
        })

        expect([first.status, second.status, thirdMissing.status]).toStrictEqual([
          httpStatusOk,
          httpStatusOk,
          httpStatusInternalServerError,
        ])
        expect(seenAuths).toStrictEqual(['Bearer token-alpha', 'Bearer token-beta'])
      }),
    ),
  )
})
