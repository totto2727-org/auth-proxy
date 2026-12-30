import type { GatewayMiddlewareContext } from '@cloudflare/zt-types'
import { describe, expect, it } from '@effect/vitest'
import { Array, Effect, Predicate, Stream } from 'effect'
import { HttpClientRequest } from 'effect/http'

import { maxGitSignPayloadBytes } from '#src/git-sign-payload.ts'
import type { GitSignConfigEnv } from '#src/git-sign-proxy.ts'
import {
  httpStatusBadRequest,
  httpStatusForbidden,
  httpStatusInternalServerError,
  httpStatusMethodNotAllowed,
  httpStatusNotFound,
  httpStatusOk,
  httpStatusPayloadTooLarge,
} from '#src/http-status.ts'
import { createGitSignProxyRuntime } from '#src/workers/git-sign-runtime.ts'
import { invokeGateway, invokeRuntimeFetch, makeTestGatewayContext, runPromise } from '#tests/gateway-boundary.ts'
import {
  buildCommitPayload,
  buildTagPayload,
  defaultAiEmail,
  generateEd25519Fixture,
  generateOpenSshKeyWithKeygen,
  isSshKeygenAvailable,
  sampleSha1Parent,
  sampleSha1Parent2,
  sampleSha256Parent,
  sampleSha256Tree,
  verifySshSignatureWithKeygen,
} from '#tests/git-sign-harness.ts'

const gitSignHost = 'git-sign-api.totto2727.dev'
const textEncoder = new TextEncoder()

const makeContext = (path: string): GatewayMiddlewareContext =>
  makeTestGatewayContext({
    host: gitSignHost,
    uri: `https://${gitSignHost}${path}`,
  })

const postSignRequest = (body: string, namespace?: string): HttpClientRequest.HttpClientRequest => {
  const base = HttpClientRequest.post(`https://${gitSignHost}/sign`).pipe(HttpClientRequest.bodyText(body))
  return Predicate.isNullish(namespace) ? base : HttpClientRequest.setHeader(base, 'x-git-sign-namespace', namespace)
}

const isValidArmoredSshSig = (armor: string): boolean => {
  const lines = armor.trim().split('\n')
  const bodyLines = lines.slice(1, -1)
  return (
    armor.startsWith('-----BEGIN SSH SIGNATURE-----\n') &&
    armor.endsWith('\n-----END SSH SIGNATURE-----\n') &&
    Array.isReadonlyArrayNonEmpty(bodyLines) &&
    Array.every(bodyLines, (line) => line.length <= 70 && /^[A-Za-z0-9+/=]+$/u.test(line))
  )
}

const runValidSigningCase = Effect.scoped(
  Effect.gen(function* () {
    const runtime = createGitSignProxyRuntime()
    yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
    const fixture = yield* generateEd25519Fixture()
    const openSshEnv: GitSignConfigEnv = { GIT_SIGN_PRIVATE_KEY: fixture.openSshPrivateKey }
    const pkcs8Env: GitSignConfigEnv = { GIT_SIGN_PRIVATE_KEY: fixture.pkcs8PrivateKey }
    const commitPayload = buildCommitPayload({
      extraHeaders: 'encoding UTF-8\nmergetag object 1111111111111111111111111111111111111111\n type commit',
      parents: [sampleSha1Parent, sampleSha1Parent2],
    })
    const sha256Commit = buildCommitPayload({
      committer: `totto2727-ai <${defaultAiEmail.toUpperCase()}> 1735560000 +0000`,
      parents: [sampleSha256Parent],
      tree: sampleSha256Tree,
    })
    const tagPayload = buildTagPayload({ object: sampleSha256Parent, type: 'tag' })

    const pubFromOpenSsh = yield* invokeGateway({
      context: makeContext('/public-key'),
      env: openSshEnv,
      request: HttpClientRequest.get(`https://${gitSignHost}/public-key`),
      runtime,
    })
    const pubFromPkcs8 = yield* invokeGateway({
      context: makeContext('/public-key'),
      env: pkcs8Env,
      request: HttpClientRequest.get(`https://${gitSignHost}/public-key`),
      runtime,
    })
    const signOpenSsh = yield* invokeGateway({
      context: makeContext('/sign'),
      env: openSshEnv,
      request: postSignRequest(commitPayload),
      runtime,
    })
    const signPkcs8 = yield* invokeGateway({
      context: makeContext('/sign'),
      env: pkcs8Env,
      request: postSignRequest(sha256Commit, 'git'),
      runtime,
    })
    const signTag = yield* invokeGateway({
      context: makeContext('/sign'),
      env: openSshEnv,
      request: postSignRequest(tagPayload),
      runtime,
    })

    return {
      armorFlags: [
        isValidArmoredSshSig(signOpenSsh.bodyText),
        isValidArmoredSshSig(signPkcs8.bodyText),
        isValidArmoredSshSig(signTag.bodyText),
      ],
      expectedPubKey: `${fixture.publicKeyLine}\n`,
      pubFromOpenSsh,
      pubFromPkcs8,
      signOpenSsh,
      signPkcs8,
      signTag,
    }
  }),
)

const runEmailAllowlistCase = Effect.scoped(
  Effect.gen(function* () {
    const runtime = createGitSignProxyRuntime()
    yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
    const fixture = yield* generateEd25519Fixture()
    const defaultEnv: GitSignConfigEnv = { GIT_SIGN_PRIVATE_KEY: fixture.openSshPrivateKey }
    const customEnv: GitSignConfigEnv = {
      GIT_SIGN_ALLOWED_EMAILS: 'Bot-One@Example.COM, bot-two@example.com',
      GIT_SIGN_PRIVATE_KEY: fixture.openSshPrivateKey,
    }
    const invalidEnv: GitSignConfigEnv = {
      GIT_SIGN_ALLOWED_EMAILS: ' , , ',
      GIT_SIGN_PRIVATE_KEY: fixture.openSshPrivateKey,
    }
    const evilCommit = buildCommitPayload({ committer: 'User <evil@example.com> 1735560000 +0900' })
    const evilTag = buildTagPayload({ tagger: 'User <evil@example.com> 1735560000 +0900' })
    const botCommit = buildCommitPayload({ committer: 'Bot <bot-one@example.com> 1735560000 +0900' })
    const defaultCommit = buildCommitPayload()

    const disallowedCommit = yield* invokeGateway({
      context: makeContext('/sign'),
      env: defaultEnv,
      request: postSignRequest(evilCommit),
      runtime,
    })
    const disallowedTag = yield* invokeGateway({
      context: makeContext('/sign'),
      env: defaultEnv,
      request: postSignRequest(evilTag),
      runtime,
    })
    const allowedCustom = yield* invokeGateway({
      context: makeContext('/sign'),
      env: customEnv,
      request: postSignRequest(botCommit),
      runtime,
    })
    const rejectedDefaultOnCustom = yield* invokeGateway({
      context: makeContext('/sign'),
      env: customEnv,
      request: postSignRequest(defaultCommit),
      runtime,
    })
    const invalidAllowlist = yield* invokeGateway({
      context: makeContext('/sign'),
      env: invalidEnv,
      request: postSignRequest(defaultCommit),
      runtime,
    })

    return [
      disallowedCommit.status,
      disallowedTag.status,
      allowedCustom.status,
      rejectedDefaultOnCustom.status,
      invalidAllowlist.status,
    ]
  }),
)

const runInvalidPayloadsCase = Effect.scoped(
  Effect.gen(function* () {
    const runtime = createGitSignProxyRuntime()
    yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
    const fixture = yield* generateEd25519Fixture()
    const env: GitSignConfigEnv = { GIT_SIGN_PRIVATE_KEY: fixture.openSshPrivateKey }
    const commitBody = buildCommitPayload()
    const badRequests = [
      postSignRequest('hello world\n'),
      postSignRequest(''),
      postSignRequest(
        buildCommitPayload({
          extraHeaders: 'gpgsig -----BEGIN SSH SIGNATURE-----\n -----END SSH SIGNATURE-----',
        }),
      ),
      postSignRequest(
        buildCommitPayload({
          extraHeaders: 'gpgsig-sha256 -----BEGIN SSH SIGNATURE-----\n -----END SSH SIGNATURE-----',
        }),
      ),
      postSignRequest(commitBody, 'file'),
      postSignRequest(commitBody, 'GIT'),
      postSignRequest(commitBody, ''),
      postSignRequest(
        buildCommitPayload({ committer: `Evil <${defaultAiEmail}> <attacker@example.com> 1735560000 +0900` }),
      ),
      postSignRequest(commitBody.replace('\n\n', '\r\n\r\n')),
      postSignRequest(buildTagPayload({ type: 'invalid' })),
      postSignRequest(buildTagPayload({ extraHeaders: 'extra header' })),
      postSignRequest(buildTagPayload({ tag: '../bad-tag' })),
      postSignRequest(buildCommitPayload({ extraHeaders: ' continuation without header' })),
    ]

    const statuses = yield* Effect.forEach(badRequests, (request) =>
      invokeGateway({ context: makeContext('/sign'), env, request, runtime }).pipe(
        Effect.map((response) => response.status),
      ),
    )

    return { expected: badRequests.map(() => httpStatusBadRequest), statuses }
  }),
)

const runBodyLimitsCase = Effect.scoped(
  Effect.gen(function* () {
    const runtime = createGitSignProxyRuntime()
    yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
    const fixture = yield* generateEd25519Fixture()
    const env: GitSignConfigEnv = { GIT_SIGN_PRIVATE_KEY: fixture.openSshPrivateKey }
    const prefix = buildCommitPayload({ message: '' })
    const exactBody = `${prefix}${'a'.repeat(maxGitSignPayloadBytes - textEncoder.encode(prefix).byteLength)}`
    const oversizedBody = `${exactBody}b`
    const oversizedBytes = textEncoder.encode(oversizedBody)
    const oversizedStream = Stream.make(oversizedBytes)
    const badContentLengthReq = postSignRequest(buildCommitPayload()).pipe(
      HttpClientRequest.setHeader('content-length', 'abc'),
    )
    const oversizedHeaderReq = postSignRequest(oversizedBody).pipe(
      HttpClientRequest.setHeader('content-length', `${oversizedBytes.byteLength}`),
    )

    const exactRes = yield* invokeGateway({
      context: makeContext('/sign'),
      env,
      request: postSignRequest(exactBody),
      runtime,
    })
    const oversizedHeaderRes = yield* invokeGateway({
      context: makeContext('/sign'),
      env,
      request: oversizedHeaderReq,
      runtime,
    })
    const oversizedStreamRes = yield* invokeGateway({
      context: makeContext('/sign'),
      env,
      request: HttpClientRequest.post(`https://${gitSignHost}/sign`).pipe(
        HttpClientRequest.bodyStream(oversizedStream),
      ),
      runtime,
    })
    const badContentLengthRes = yield* invokeGateway({
      context: makeContext('/sign'),
      env,
      request: badContentLengthReq,
      runtime,
    })

    return [exactRes.status, oversizedHeaderRes.status, oversizedStreamRes.status, badContentLengthRes.status]
  }),
)

const runGatewayBoundaryCase = Effect.scoped(
  Effect.gen(function* () {
    const runtime = createGitSignProxyRuntime()
    yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
    const keyAlpha = yield* generateEd25519Fixture()
    const envAlpha: GitSignConfigEnv = { GIT_SIGN_PRIVATE_KEY: keyAlpha.openSshPrivateKey }
    const commitBody = buildCommitPayload()

    const directSign = yield* invokeRuntimeFetch(runtime, postSignRequest(commitBody), envAlpha)
    const directPubKey = yield* invokeRuntimeFetch(
      runtime,
      HttpClientRequest.get(`https://${gitSignHost}/public-key`),
      envAlpha,
    )
    const directUnknown = yield* invokeRuntimeFetch(
      runtime,
      HttpClientRequest.get(`https://${gitSignHost}/unknown`),
      envAlpha,
    )
    const missingIdentity = yield* invokeGateway({
      context: makeTestGatewayContext({
        host: gitSignHost,
        identity: 'none',
        uri: `https://${gitSignHost}/public-key`,
      }),
      env: envAlpha,
      request: HttpClientRequest.get(`https://${gitSignHost}/public-key`),
      runtime,
    })
    const wrongHost = yield* invokeGateway({
      context: makeTestGatewayContext({ host: 'evil.example.com', uri: 'https://evil.example.com/public-key' }),
      env: envAlpha,
      request: HttpClientRequest.get('https://evil.example.com/public-key'),
      runtime,
    })
    const health = yield* invokeRuntimeFetch(
      runtime,
      HttpClientRequest.get('https://worker.internal/_health'),
      envAlpha,
    )

    return [
      directSign.status,
      directPubKey.status,
      directUnknown.status,
      missingIdentity.status,
      wrongHost.status,
      health.status,
    ]
  }),
)

const runRoutesAndEnvIsolationCase = Effect.scoped(
  Effect.gen(function* () {
    const runtime = createGitSignProxyRuntime()
    yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
    const keyAlpha = yield* generateEd25519Fixture()
    const keyBeta = yield* generateEd25519Fixture()
    const envAlpha: GitSignConfigEnv = { GIT_SIGN_PRIVATE_KEY: keyAlpha.openSshPrivateKey }
    const envBeta: GitSignConfigEnv = { GIT_SIGN_PRIVATE_KEY: keyBeta.openSshPrivateKey }
    const emptyEnv: GitSignConfigEnv = { GIT_SIGN_PRIVATE_KEY: undefined }

    const notFound = yield* invokeGateway({
      context: makeContext('/unknown'),
      env: envAlpha,
      request: HttpClientRequest.get(`https://${gitSignHost}/unknown`),
      runtime,
    })
    const signGet = yield* invokeGateway({
      context: makeContext('/sign'),
      env: envAlpha,
      request: HttpClientRequest.get(`https://${gitSignHost}/sign`),
      runtime,
    })
    const pubKeyPost = yield* invokeGateway({
      context: makeContext('/public-key'),
      env: envAlpha,
      request: HttpClientRequest.post(`https://${gitSignHost}/public-key`),
      runtime,
    })
    const pubAlpha = yield* invokeGateway({
      context: makeContext('/public-key'),
      env: envAlpha,
      request: HttpClientRequest.get(`https://${gitSignHost}/public-key`),
      runtime,
    })
    const pubBeta = yield* invokeGateway({
      context: makeContext('/public-key'),
      env: envBeta,
      request: HttpClientRequest.get(`https://${gitSignHost}/public-key`),
      runtime,
    })
    const missingKey = yield* invokeGateway({
      context: makeContext('/public-key'),
      env: emptyEnv,
      request: HttpClientRequest.get(`https://${gitSignHost}/public-key`),
      runtime,
    })

    return {
      expectedPubKeys: [`${keyAlpha.publicKeyLine}\n`, `${keyBeta.publicKeyLine}\n`],
      pubKeys: [pubAlpha.bodyText, pubBeta.bodyText],
      statusAndAllow: [
        notFound.status,
        signGet.status,
        pubKeyPost.status,
        missingKey.status,
        signGet.headers['allow'],
        pubKeyPost.headers['allow'],
      ],
    }
  }),
)

const runInteropCase = Effect.scoped(
  Effect.gen(function* () {
    const runtime = createGitSignProxyRuntime()
    yield* Effect.addFinalizer(() => runPromise(runtime.dispose))
    const keygenPair = yield* generateOpenSshKeyWithKeygen('')
    const pkcs8Fixture = yield* generateEd25519Fixture()
    const env: GitSignConfigEnv = { GIT_SIGN_PRIVATE_KEY: keygenPair.privateKeyPem }
    const pkcs8Env: GitSignConfigEnv = { GIT_SIGN_PRIVATE_KEY: pkcs8Fixture.pkcs8PrivateKey }
    const commitText = buildCommitPayload()
    const tagText = buildTagPayload()

    const pubKeyRes = yield* invokeGateway({
      context: makeContext('/public-key'),
      env,
      request: HttpClientRequest.get(`https://${gitSignHost}/public-key`),
      runtime,
    })
    const commitSig = yield* invokeGateway({
      context: makeContext('/sign'),
      env,
      request: postSignRequest(commitText),
      runtime,
    })
    const tagSig = yield* invokeGateway({
      context: makeContext('/sign'),
      env,
      request: postSignRequest(tagText),
      runtime,
    })
    const pkcs8Sig = yield* invokeGateway({
      context: makeContext('/sign'),
      env: pkcs8Env,
      request: postSignRequest(commitText),
      runtime,
    })

    const results = yield* Effect.all([
      verifySshSignatureWithKeygen({
        allowedPublicKeyLine: keygenPair.publicKeyLine,
        namespace: 'git',
        payloadBytes: textEncoder.encode(commitText),
        signatureArmor: commitSig.bodyText,
        signerEmail: defaultAiEmail,
      }),
      verifySshSignatureWithKeygen({
        allowedPublicKeyLine: keygenPair.publicKeyLine,
        namespace: 'git',
        payloadBytes: textEncoder.encode(tagText),
        signatureArmor: tagSig.bodyText,
        signerEmail: defaultAiEmail,
      }),
      verifySshSignatureWithKeygen({
        allowedPublicKeyLine: keygenPair.publicKeyLine,
        namespace: 'git',
        payloadBytes: textEncoder.encode(`${commitText}tampered`),
        signatureArmor: commitSig.bodyText,
        signerEmail: defaultAiEmail,
      }),
      verifySshSignatureWithKeygen({
        allowedPublicKeyLine: keygenPair.publicKeyLine,
        namespace: 'file',
        payloadBytes: textEncoder.encode(commitText),
        signatureArmor: commitSig.bodyText,
        signerEmail: defaultAiEmail,
      }),
      verifySshSignatureWithKeygen({
        allowedPublicKeyLine: pkcs8Fixture.publicKeyLine,
        namespace: 'git',
        payloadBytes: textEncoder.encode(commitText),
        signatureArmor: pkcs8Sig.bodyText,
        signerEmail: defaultAiEmail,
      }),
    ])

    return { expectedPubKey: `${keygenPair.publicKeyLine}\n`, pubKeyBody: pubKeyRes.bodyText, results }
  }),
)

describe('auth-proxy-git-sign routes, security, and interop', () => {
  it.effect('serves derived OpenSSH public key and signs commits/tags with OpenSSH or PKCS#8 keys', () =>
    Effect.gen(function* () {
      const out = yield* runValidSigningCase

      expect([
        out.pubFromOpenSsh.status,
        out.pubFromOpenSsh.headers['content-type'],
        out.pubFromOpenSsh.bodyText,
      ]).toStrictEqual([httpStatusOk, 'text/plain; charset=utf-8', out.expectedPubKey])
      expect(out.pubFromPkcs8.bodyText).toBe(out.pubFromOpenSsh.bodyText)
      expect([
        out.signOpenSsh.status,
        out.signOpenSsh.headers['content-type'],
        out.signPkcs8.status,
        out.signTag.status,
      ]).toStrictEqual([httpStatusOk, 'text/plain; charset=utf-8', httpStatusOk, httpStatusOk])
      expect(out.armorFlags).toStrictEqual([true, true, true])
    }),
  )

  it.effect('enforces GIT_SIGN_ALLOWED_EMAILS allowlist and defaults to the AI email', () =>
    Effect.gen(function* () {
      const statuses = yield* runEmailAllowlistCase

      expect(statuses).toStrictEqual([
        httpStatusForbidden,
        httpStatusForbidden,
        httpStatusOk,
        httpStatusForbidden,
        httpStatusInternalServerError,
      ])
    }),
  )

  it.effect('rejects non-Git payloads, gpgsig headers, forged idents, and invalid namespaces with 400', () =>
    Effect.gen(function* () {
      const out = yield* runInvalidPayloadsCase

      expect(out.statuses).toStrictEqual(out.expected)
    }),
  )

  it.effect('enforces exact 1 MiB body limit with 413 for Content-Length and streamed bodies', () =>
    Effect.gen(function* () {
      const statuses = yield* runBodyLimitsCase

      expect(statuses).toStrictEqual([
        httpStatusOk,
        httpStatusPayloadTooLarge,
        httpStatusPayloadTooLarge,
        httpStatusBadRequest,
      ])
    }),
  )

  it.effect('denies direct fetches, missing identity, and wrong hosts while serving /_health', () =>
    Effect.gen(function* () {
      const statuses = yield* runGatewayBoundaryCase

      expect(statuses).toStrictEqual([
        httpStatusForbidden,
        httpStatusForbidden,
        httpStatusForbidden,
        httpStatusForbidden,
        httpStatusForbidden,
        httpStatusOk,
      ])
    }),
  )

  it.effect('returns 404/405 for unknown paths/methods, 500 on missing key, and isolates env', () =>
    Effect.gen(function* () {
      const out = yield* runRoutesAndEnvIsolationCase

      expect(out.statusAndAllow).toStrictEqual([
        httpStatusNotFound,
        httpStatusMethodNotAllowed,
        httpStatusMethodNotAllowed,
        httpStatusInternalServerError,
        'POST',
        'GET',
      ])
      expect(out.pubKeys).toStrictEqual(out.expectedPubKeys)
    }),
  )

  it.effect('verifies commit and annotated tag SSHSIG outputs with ssh-keygen -Y verify', () =>
    Effect.gen(function* () {
      const available = yield* isSshKeygenAvailable()
      if (!available) {
        return
      }
      const outcome = yield* runInteropCase

      expect(outcome.pubKeyBody).toBe(outcome.expectedPubKey)
      expect(outcome.results).toStrictEqual([true, true, false, false, true])
    }),
  )
})
