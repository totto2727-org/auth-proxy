import { Array, Data, Effect, String } from 'effect'
import { Digest, Signature } from 'effect/crypto'
import { Base64 } from 'effect/encoding'

import { concatByteArrays, encodeSshString, encodeSshUint32 } from './git-sign-key.ts'
import type { ParsedGitSignKey } from './git-sign-key.ts'
import { gitSignNamespace } from './git-sign-payload.ts'

const sshSigVersion = 1
const sshSigArmorLineLength = 70
const emptyByteLength = 0
const textEncoder = new TextEncoder()
const sshSigMagicBytes = textEncoder.encode('SSHSIG')
const sshSigKeyTypeBytes = textEncoder.encode('ssh-ed25519')
const sshSigHashAlgorithmBytes = textEncoder.encode('sha512')
const sshSigEmptyBytes = new Uint8Array(emptyByteLength)
const sshSigArmorBegin = '-----BEGIN SSH SIGNATURE-----'
const sshSigArmorEnd = '-----END SSH SIGNATURE-----'

export class GitSignSignatureError extends Data.TaggedError('GitSignSignatureError')<{
  reason: string
}> {}

const wrapBase64Lines = (encoded: string, lineLength: number): string => {
  const lineCount = Math.ceil(encoded.length / lineLength)
  return Array.makeBy(lineCount, (index) => {
    const start = index * lineLength
    return String.slice(start, start + lineLength)(encoded)
  }).join('\n')
}

export const signGitPayloadSshSig = (
  signingKey: ParsedGitSignKey,
  payload: Uint8Array,
  namespace = gitSignNamespace,
): Effect.Effect<string, GitSignSignatureError, Digest.Digest | Signature.Signature> =>
  Effect.gen(function* () {
    const digestService = yield* Digest.Digest
    const payloadHash = yield* digestService.digest(Digest.sha512, payload)
    const namespaceBytes = textEncoder.encode(namespace)
    const toSign = concatByteArrays([
      sshSigMagicBytes,
      encodeSshString(namespaceBytes),
      encodeSshString(sshSigEmptyBytes),
      encodeSshString(sshSigHashAlgorithmBytes),
      encodeSshString(payloadHash),
    ])
    const signatureService = yield* Signature.Signature
    const privateKey = yield* Signature.privateKey(Signature.ed25519, signingKey.seed).pipe(
      Effect.mapError(() => new GitSignSignatureError({ reason: 'Failed to import Ed25519 signing seed' })),
    )
    const ed25519Sig64 = yield* signatureService
      .sign(privateKey, toSign)
      .pipe(Effect.mapError(() => new GitSignSignatureError({ reason: 'Failed to sign SSHSIG payload with Ed25519' })))
    const signatureBlob = concatByteArrays([encodeSshString(sshSigKeyTypeBytes), encodeSshString(ed25519Sig64)])
    const sigBlob = concatByteArrays([
      sshSigMagicBytes,
      encodeSshUint32(sshSigVersion),
      encodeSshString(signingKey.publicKeyBlob),
      encodeSshString(namespaceBytes),
      encodeSshString(sshSigEmptyBytes),
      encodeSshString(sshSigHashAlgorithmBytes),
      encodeSshString(signatureBlob),
    ])
    return `${sshSigArmorBegin}\n${wrapBase64Lines(Base64.encode(sigBlob), sshSigArmorLineLength)}\n${sshSigArmorEnd}\n`
  })
