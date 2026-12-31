import { NodeServices } from '@effect/platform-node'
import { Array, Data, Effect, FileSystem, Layer, Path, Stream, String } from 'effect'
import { Digest, KeyFormat, SecureRandom, Signature } from 'effect/crypto'
import { Base64 } from 'effect/encoding'
import { ChildProcess, ChildProcessSpawner } from 'effect/process'

import {
  concatByteArrays,
  encodeOpenSshEd25519PublicKeyBlob,
  encodeSshString,
  encodeSshUint32,
  formatOpenSshPublicKeyLine,
} from '#src/git-sign-key.ts'
import { gitSignAllowedEmail } from '#src/git-sign-payload.ts'

const zeroExitCode = 0
const zeroOffset = 0
const oneStep = 1
const openSshLineWidth = 70
const sshCipherBlockSize = 8
const defaultCheckInt = 0x12_34_56_78
const sha256HexLength = 64
const textEncoder = new TextEncoder()
const dummyRsaModulus = textEncoder.encode('stub')
const openSshMagic = textEncoder.encode('openssh-key-v1\0')
const openSshBegin = '-----BEGIN OPENSSH PRIVATE KEY-----'
const openSshEnd = '-----END OPENSSH PRIVATE KEY-----'

class SshKeygenTestError extends Data.TaggedError('SshKeygenTestError')<{
  exitCode: number
}> {}

const cryptoLayer = Digest.layerWebCrypto.pipe(
  // oxlint-disable-next-line rules/no-effect-provide -- Test harness chains WebCrypto Signature layer for Ed25519 fixtures.
  Layer.provideMerge(Signature.layerWebCrypto),
  // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides WebCrypto SecureRandom required by Signature.layerWebCrypto.
  Layer.provideMerge(SecureRandom.layerWebCrypto),
)

export const runWithGitSignCrypto = <A, E>(
  effect: Effect.Effect<A, E, Digest.Digest | SecureRandom.SecureRandom | Signature.Signature>,
): Effect.Effect<A, E> =>
  // oxlint-disable-next-line rules/no-effect-provide -- Test harness supplies WebCrypto services for Ed25519/SHA-512 fixtures.
  effect.pipe(Effect.provide(cryptoLayer))

const wrapLines = (encoded: string, width: number): string => {
  const lineCount = Math.ceil(encoded.length / width)
  return Array.makeBy(lineCount, (index) => {
    const start = index * width
    return String.slice(start, start + width)(encoded)
  }).join('\n')
}

export interface OpenSshEncodeOptions {
  checkInt1?: number
  checkInt2?: number
  cipherName?: string
  comment?: string
  kdfName?: string
  kdfOptions?: Uint8Array
  keyCount?: number
  keyType?: string
  paddingOverride?: Uint8Array
  privateKeypairOverride?: Uint8Array
  privatePubOverride?: Uint8Array
  publicKeyBytes: Uint8Array
  seed: Uint8Array
  trailingBytes?: Uint8Array
}

const buildOpenSshPadding = (length: number): Uint8Array => {
  const remainder = length % sshCipherBlockSize
  const padLength = remainder === zeroOffset ? zeroOffset : sshCipherBlockSize - remainder
  return new Uint8Array(Array.makeBy(padLength, (index) => index + oneStep))
}

export const encodeOpenSshPrivateKey = ({
  checkInt1 = defaultCheckInt,
  checkInt2 = defaultCheckInt,
  cipherName = 'none',
  comment = 'auth-proxy-git-sign',
  kdfName = 'none',
  kdfOptions = new Uint8Array(zeroOffset),
  keyCount = oneStep,
  keyType = 'ssh-ed25519',
  paddingOverride,
  privateKeypairOverride,
  privatePubOverride,
  publicKeyBytes,
  seed,
  trailingBytes = new Uint8Array(zeroOffset),
}: OpenSshEncodeOptions): string => {
  const keyTypeBytes = textEncoder.encode(keyType)
  const publicBlob =
    keyType === 'ssh-ed25519'
      ? encodeOpenSshEd25519PublicKeyBlob(publicKeyBytes)
      : concatByteArrays([encodeSshString(keyTypeBytes), encodeSshString(publicKeyBytes)])
  const privateKeypair = privateKeypairOverride ?? concatByteArrays([seed, publicKeyBytes])
  const privatePrefix = concatByteArrays([
    encodeSshUint32(checkInt1),
    encodeSshUint32(checkInt2),
    encodeSshString(keyTypeBytes),
    encodeSshString(privatePubOverride ?? publicKeyBytes),
    encodeSshString(privateKeypair),
    encodeSshString(textEncoder.encode(comment)),
  ])
  const padding = paddingOverride ?? buildOpenSshPadding(privatePrefix.byteLength)
  const privateSection = concatByteArrays([privatePrefix, padding])
  const binary = concatByteArrays([
    openSshMagic,
    encodeSshString(textEncoder.encode(cipherName)),
    encodeSshString(textEncoder.encode(kdfName)),
    encodeSshString(kdfOptions),
    encodeSshUint32(keyCount),
    encodeSshString(publicBlob),
    encodeSshString(privateSection),
    trailingBytes,
  ])
  return `${openSshBegin}\n${wrapLines(Base64.encode(binary), openSshLineWidth)}\n${openSshEnd}\n`
}

export interface GeneratedEd25519Fixture {
  openSshPrivateKey: string
  pkcs8PrivateKey: string
  publicKeyBytes: Uint8Array
  publicKeyLine: string
  seed: Uint8Array
}

export const generateEd25519Fixture = (): Effect.Effect<GeneratedEd25519Fixture> =>
  runWithGitSignCrypto(
    Effect.gen(function* () {
      const signatureService = yield* Signature.Signature
      const { privateKey, publicKey } = yield* signatureService.generateKeyPair(Signature.ed25519)
      const seed = yield* Signature.toBytes(privateKey)
      const publicKeyBytes = yield* Signature.toBytes(publicKey)
      const pkcs8PrivateKey = yield* KeyFormat.encode(KeyFormat.pem(KeyFormat.pkcs8), privateKey)
      const openSshPrivateKey = encodeOpenSshPrivateKey({ publicKeyBytes, seed })
      const publicKeyLine = formatOpenSshPublicKeyLine(publicKeyBytes)
      return { openSshPrivateKey, pkcs8PrivateKey, publicKeyBytes, publicKeyLine, seed }
    }),
  ).pipe(Effect.orDie)

export const generateEcdsaP256Pkcs8Pem = (): Effect.Effect<string> =>
  runWithGitSignCrypto(
    Effect.gen(function* () {
      const signatureService = yield* Signature.Signature
      const { privateKey } = yield* signatureService.generateKeyPair(Signature.ecdsaP256)
      return yield* KeyFormat.encode(KeyFormat.pem(KeyFormat.pkcs8), privateKey)
    }),
  ).pipe(Effect.orDie)

export const encodeOpenSshRsaStub = (): string => {
  const keyTypeBytes = textEncoder.encode('ssh-rsa')
  const publicBlob = concatByteArrays([encodeSshString(keyTypeBytes), encodeSshString(dummyRsaModulus)])
  const privatePrefix = concatByteArrays([
    encodeSshUint32(defaultCheckInt),
    encodeSshUint32(defaultCheckInt),
    encodeSshString(keyTypeBytes),
    encodeSshString(dummyRsaModulus),
    encodeSshString(textEncoder.encode('rsa-stub')),
  ])
  const privateSection = concatByteArrays([privatePrefix, buildOpenSshPadding(privatePrefix.byteLength)])
  const binary = concatByteArrays([
    openSshMagic,
    encodeSshString(textEncoder.encode('none')),
    encodeSshString(textEncoder.encode('none')),
    encodeSshString(new Uint8Array(zeroOffset)),
    encodeSshUint32(oneStep),
    encodeSshString(publicBlob),
    encodeSshString(privateSection),
  ])
  return `${openSshBegin}\n${wrapLines(Base64.encode(binary), openSshLineWidth)}\n${openSshEnd}\n`
}

export const sampleSha1Tree = '4b825dc642cb6eb9a060e54bf8d69288fbee4904'
export const sampleSha1Parent = '1111111111111111111111111111111111111111'
export const sampleSha1Parent2 = '2222222222222222222222222222222222222222'
export const sampleSha256Tree = 'a'.repeat(sha256HexLength)
export const sampleSha256Parent = 'b'.repeat(sha256HexLength)

export const buildCommitPayload = (options?: {
  author?: string
  committer?: string
  extraHeaders?: string
  message?: string
  parents?: string[]
  tree?: string
}): string => {
  const tree = options?.tree ?? sampleSha1Tree
  const parents = options?.parents ?? [sampleSha1Parent]
  const author = options?.author ?? `totto2727-ai <${gitSignAllowedEmail}> 1735560000 +0900`
  const committer = options?.committer ?? `totto2727-ai <${gitSignAllowedEmail}> 1735560000 +0900`
  const extraHeaders = options?.extraHeaders ?? ''
  const message = options?.message ?? 'feat: add git signing worker\n'
  const lines = [
    `tree ${tree}`,
    ...parents.map((parent) => `parent ${parent}`),
    `author ${author}`,
    `committer ${committer}`,
  ]
  if (!String.isEmpty(extraHeaders)) {
    lines.push(extraHeaders)
  }
  return `${lines.join('\n')}\n\n${message}`
}

export const buildTagPayload = (options?: {
  extraHeaders?: string
  message?: string
  object?: string
  tag?: string
  tagger?: string
  type?: string
}): string => {
  const object = options?.object ?? sampleSha1Parent
  const objectType = options?.type ?? 'commit'
  const tag = options?.tag ?? 'v1.0.0'
  const tagger = options?.tagger ?? `totto2727-ai <${gitSignAllowedEmail}> 1735560000 +0900`
  const extraHeaders = options?.extraHeaders ?? ''
  const message = options?.message ?? 'Release v1.0.0\n'
  const lines = [`object ${object}`, `type ${objectType}`, `tag ${tag}`, `tagger ${tagger}`]
  if (!String.isEmpty(extraHeaders)) {
    lines.push(extraHeaders)
  }
  return `${lines.join('\n')}\n\n${message}`
}

export const isSshKeygenAvailable = (): Effect.Effect<boolean> =>
  Effect.scoped(
    Effect.gen(function* () {
      const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
      const exitCode = yield* spawner.exitCode(ChildProcess.make('sh', ['-c', 'command -v ssh-keygen >/dev/null 2>&1']))
      return exitCode === zeroExitCode
    }),
  ).pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides NodeServices to detect ssh-keygen.
    Effect.provide(NodeServices.layer),
    Effect.orElseSucceed(() => false),
  )

export const generateOpenSshKeyWithKeygen = (
  passphrase: string,
): Effect.Effect<{ privateKeyPem: string; publicKeyLine: string }> =>
  Effect.scoped(
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
      const tempDir = yield* fs.makeTempDirectoryScoped({ prefix: 'auth-proxy-git-sign-key-' })
      const keyPath = path.join(tempDir, 'id_ed25519')
      const exitCode = yield* spawner.exitCode(
        ChildProcess.make('ssh-keygen', [
          '-q',
          '-t',
          'ed25519',
          '-N',
          passphrase,
          '-C',
          'auth-proxy-git-sign',
          '-f',
          keyPath,
        ]),
      )
      if (exitCode !== zeroExitCode) {
        return yield* Effect.die(new SshKeygenTestError({ exitCode }))
      }
      const privateKeyPem = yield* fs.readFileString(keyPath)
      const publicKeyLine = String.trim(yield* fs.readFileString(`${keyPath}.pub`))
      return { privateKeyPem, publicKeyLine }
    }),
  ).pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides NodeServices for ssh-keygen key generation.
    Effect.provide(NodeServices.layer),
    Effect.orDie,
  )

export interface VerifySshSigInput {
  allowedPublicKeyLine: string
  namespace: string
  payloadBytes: Uint8Array
  signatureArmor: string
  signerEmail: string
}

export const verifySshSignatureWithKeygen = ({
  allowedPublicKeyLine,
  namespace,
  payloadBytes,
  signatureArmor,
  signerEmail,
}: VerifySshSigInput): Effect.Effect<boolean> =>
  Effect.scoped(
    Effect.gen(function* () {
      const fs = yield* FileSystem.FileSystem
      const path = yield* Path.Path
      const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
      const tempDir = yield* fs.makeTempDirectoryScoped({ prefix: 'auth-proxy-git-sign-verify-' })
      const allowedSignersPath = path.join(tempDir, 'allowed_signers')
      const signaturePath = path.join(tempDir, 'payload.sig')
      yield* fs.writeFileString(
        allowedSignersPath,
        `${signerEmail} namespaces="${namespace}" ${allowedPublicKeyLine}\n`,
      )
      yield* fs.writeFileString(signaturePath, signatureArmor)
      const command = ChildProcess.make(
        'ssh-keygen',
        ['-Y', 'verify', '-f', allowedSignersPath, '-I', signerEmail, '-n', namespace, '-s', signaturePath],
        { stdin: Stream.make(payloadBytes) },
      )
      const exitCode = yield* spawner.exitCode(command)
      return exitCode === zeroExitCode
    }),
  ).pipe(
    // oxlint-disable-next-line rules/no-effect-provide -- Test harness provides NodeServices for real ssh-keygen verification.
    Effect.provide(NodeServices.layer),
    Effect.orDie,
  )
