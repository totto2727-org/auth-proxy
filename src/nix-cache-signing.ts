import { Data, Effect, Option, Result, String } from 'effect'
import { Signature } from 'effect/crypto'
import { Base64 } from 'effect/encoding'

const nixKeyNamePattern = /^[A-Za-z0-9._-]+$/u
const ed25519SeedByteLength = 32
const ed25519PublicKeyByteLength = 32
const ed25519SecretKeypairByteLength = ed25519SeedByteLength + ed25519PublicKeyByteLength
const ed25519SignatureByteLength = 64
const sliceStart = 0
const colonStep = 1
const textEncoder = new TextEncoder()

export class NixSigningKeyError extends Data.TaggedError('NixSigningKeyError')<{
  reason: string
}> {}

export interface ParsedNixSigningKey {
  keyName: string
  seed: Uint8Array
  publicKeyBytes: Uint8Array
}

export interface ParsedNixPublicKey {
  keyName: string
  publicKeyBytes: Uint8Array
}

const splitColonPair = (raw: string): Option.Option<[string, string]> => {
  const trimmed = String.trim(raw)
  const colonIndex = String.indexOf(':')(trimmed)
  if (Option.isNone(colonIndex)) {
    return Option.none()
  }
  const keyName = String.slice(sliceStart, colonIndex.value)(trimmed)
  const encodedValue = String.slice(colonIndex.value + colonStep)(trimmed)
  if (!nixKeyNamePattern.test(keyName) || String.isEmpty(encodedValue)) {
    return Option.none()
  }
  return Option.some([keyName, encodedValue])
}

const decodeBase64Bytes = (encoded: string, label: string): Effect.Effect<Uint8Array, NixSigningKeyError> => {
  const decoded = Base64.decode(encoded)
  if (Result.isFailure(decoded)) {
    return Effect.fail(new NixSigningKeyError({ reason: `Invalid base64 in ${label}` }))
  }
  return Effect.succeed(decoded.success)
}

export const parseNixSigningKey = (raw: string): Effect.Effect<ParsedNixSigningKey, NixSigningKeyError> =>
  Effect.gen(function* () {
    const pair = splitColonPair(raw)
    if (Option.isNone(pair)) {
      return yield* Effect.fail(
        new NixSigningKeyError({ reason: 'Nix signing key must have format <key-name>:<base64-64byte-keypair>' }),
      )
    }
    const [keyName, encodedKeypair] = pair.value
    const keypairBytes = yield* decodeBase64Bytes(encodedKeypair, 'Nix signing key')
    if (keypairBytes.byteLength !== ed25519SecretKeypairByteLength) {
      return yield* Effect.fail(
        new NixSigningKeyError({
          reason: `Nix signing key must decode to ${ed25519SecretKeypairByteLength} bytes`,
        }),
      )
    }
    const seed = keypairBytes.slice(sliceStart, ed25519SeedByteLength)
    const publicKeyBytes = keypairBytes.slice(ed25519SeedByteLength, ed25519SecretKeypairByteLength)
    return { keyName, publicKeyBytes, seed }
  })

export const parseNixPublicKey = (raw: string): Effect.Effect<ParsedNixPublicKey, NixSigningKeyError> =>
  Effect.gen(function* () {
    const pair = splitColonPair(raw)
    if (Option.isNone(pair)) {
      return yield* Effect.fail(
        new NixSigningKeyError({ reason: 'Nix public key must have format <key-name>:<base64-32byte-pubkey>' }),
      )
    }
    const [keyName, encodedPublicKey] = pair.value
    const publicKeyBytes = yield* decodeBase64Bytes(encodedPublicKey, 'Nix public key')
    if (publicKeyBytes.byteLength !== ed25519PublicKeyByteLength) {
      return yield* Effect.fail(
        new NixSigningKeyError({
          reason: `Nix public key must decode to ${ed25519PublicKeyByteLength} bytes`,
        }),
      )
    }
    return { keyName, publicKeyBytes }
  })

export const deriveNixPublicKey = (secretKey: string): Effect.Effect<string, NixSigningKeyError> =>
  parseNixSigningKey(secretKey).pipe(
    Effect.map(({ keyName, publicKeyBytes }) => `${keyName}:${Base64.encode(publicKeyBytes)}`),
  )

export const signNixFingerprint = (
  signingKey: ParsedNixSigningKey,
  fingerprint: string,
): Effect.Effect<string, NixSigningKeyError, Signature.Signature> =>
  Effect.gen(function* () {
    const signatureService = yield* Signature.Signature
    const privateKey = yield* Signature.privateKey(Signature.ed25519, signingKey.seed).pipe(
      Effect.mapError(() => new NixSigningKeyError({ reason: 'Failed to decode Ed25519 signing seed' })),
    )
    const signatureBytes = yield* signatureService
      .sign(privateKey, textEncoder.encode(fingerprint))
      .pipe(
        Effect.mapError(() => new NixSigningKeyError({ reason: 'Failed to sign narinfo fingerprint with Ed25519' })),
      )
    return `${signingKey.keyName}:${Base64.encode(signatureBytes)}`
  })

export interface VerifyNixSignatureInput {
  fingerprint: string
  publicKey: string
  signature: string
}

export const verifyNixSignature = ({
  fingerprint,
  publicKey,
  signature,
}: VerifyNixSignatureInput): Effect.Effect<boolean, NixSigningKeyError, Signature.Signature> =>
  Effect.gen(function* () {
    const parsedKey = yield* parseNixPublicKey(publicKey)
    const sigPair = splitColonPair(signature)
    if (Option.isNone(sigPair)) {
      return false
    }
    const [sigKeyName, encodedSig] = sigPair.value
    if (sigKeyName !== parsedKey.keyName) {
      return false
    }
    const sigBytes = yield* decodeBase64Bytes(encodedSig, 'Nix signature')
    if (sigBytes.byteLength !== ed25519SignatureByteLength) {
      return false
    }
    const signatureService = yield* Signature.Signature
    const cryptoPublicKey = yield* Signature.publicKey(Signature.ed25519, parsedKey.publicKeyBytes).pipe(
      Effect.mapError(() => new NixSigningKeyError({ reason: 'Failed to decode Ed25519 public key' })),
    )
    return yield* signatureService
      .verify(cryptoPublicKey, sigBytes, textEncoder.encode(fingerprint))
      .pipe(Effect.mapError(() => new NixSigningKeyError({ reason: 'Failed to verify Ed25519 signature' })))
  })
