import { Array, Data, Effect, Predicate, Result, Schema, String } from 'effect'
import { KeyFormat, Signature } from 'effect/crypto'
import { Base64 } from 'effect/encoding'

const zeroOffset = 0
const oneStep = 1
const twoSteps = 2
const uint32ByteLength = 4
const sshCipherBlockSize = 8
const ed25519KeyByteLength = 32
const ed25519PrivateKeypairByteLength = 64
const maxDerLengthBytes = 4
const derSequenceTag = 0x30
const derIntegerTag = 0x02
const derOidTag = 0x06
const derLongLengthFlag = 0x80
const byteBase = 256
const pkcs8VersionZero = 0x00
const pkcs8VersionOne = 0x01
const pkcs8VersionLength = 1
const derEd25519AlgIdLength = 0x05
const derEd25519OidLength = 0x03
const oidIsoByte = 43
const oidEd25519ByteA = 0x65
const oidEd25519ByteB = 0x70
const pemMinLineCount = 3
const sshKeyTypeName = 'ssh-ed25519'
const defaultPublicKeyComment = 'auth-proxy-git-sign'
const openSshBeginMarker = '-----BEGIN OPENSSH PRIVATE KEY-----'
const openSshEndMarker = '-----END OPENSSH PRIVATE KEY-----'
const pkcs8BeginMarker = '-----BEGIN PRIVATE KEY-----'
const pkcs8EndMarker = '-----END PRIVATE KEY-----'
const encryptedPkcs8Marker = '-----BEGIN ENCRYPTED PRIVATE KEY-----'
const legacyEncryptedMarker = 'Proc-Type: 4,ENCRYPTED'
const unsupportedPemMarkers = [
  '-----BEGIN RSA PRIVATE KEY-----',
  '-----BEGIN EC PRIVATE KEY-----',
  '-----BEGIN DSA PRIVATE KEY-----',
]
const base64LinePattern = /^[A-Za-z0-9+/=]+$/u
const textEncoder = new TextEncoder()
const utf8Decoder = new TextDecoder('utf-8', { fatal: true })
const openSshKeyTypeBytes = textEncoder.encode(sshKeyTypeName)
const openSshMagicBytes = textEncoder.encode('openssh-key-v1\0')
// RFC 8410 Section 3: Ed25519 AlgorithmIdentifier DER (SEQUENCE { OID 1.3.101.112 }) with absent parameters.
const ed25519AlgorithmIdDer = new Uint8Array([
  derSequenceTag,
  derEd25519AlgIdLength,
  derOidTag,
  derEd25519OidLength,
  oidIsoByte,
  oidEd25519ByteA,
  oidEd25519ByteB,
])

export type GitSignKeyErrorCode = 'EncryptedKey' | 'UnsupportedKeyType' | 'MalformedKey' | 'CryptoFailure'

export class GitSignKeyError extends Data.TaggedError('GitSignKeyError')<{
  code: GitSignKeyErrorCode
  reason: string
}> {}

export interface ParsedGitSignKey {
  seed: Uint8Array
  publicKeyBytes: Uint8Array
  publicKeyBlob: Uint8Array
  publicKeyLine: string
}

interface CursorResult<Value> {
  nextOffset: number
  value: Value
}

interface DerTlv {
  tag: number
  contentOffset: number
  contentLength: number
  endOffset: number
}

const NonEmptyKeyTextSchema = Schema.Trim.pipe(Schema.decodeTo(Schema.NonEmptyString))
const Ed25519Byte32Schema = Schema.instanceOf(Uint8Array).pipe(
  Schema.check(
    Schema.makeFilter((bytes) => bytes.byteLength === ed25519KeyByteLength || 'Expected 32-byte Ed25519 key material'),
  ),
)
const OpenSshUnencryptedHeaderSchema = Schema.Struct({
  cipherName: Schema.String,
  kdfName: Schema.String,
  keyCount: Schema.Number,
}).pipe(
  Schema.check(
    Schema.makeFilter(
      ({ cipherName, kdfName, keyCount }) =>
        (cipherName === 'none' && kdfName === 'none' && keyCount === oneStep) ||
        'OpenSSH private key must be unencrypted with exactly one key',
    ),
  ),
)
const ValidatedKeyPairSchema = Schema.Struct({
  publicKeyBytes: Ed25519Byte32Schema,
  seed: Ed25519Byte32Schema,
})

const decodeNonEmptyKeyText = Schema.decodeEffect(NonEmptyKeyTextSchema)
const decodeOpenSshHeader = Schema.decodeEffect(OpenSshUnencryptedHeaderSchema)
const decodeValidatedKeyPair = Schema.decodeEffect(ValidatedKeyPairSchema)

const failKey = (code: GitSignKeyErrorCode, reason: string): Effect.Effect<never, GitSignKeyError> =>
  Effect.fail(new GitSignKeyError({ code, reason }))

export const concatByteArrays = (parts: Uint8Array[]): Uint8Array => {
  const totalBytes = Array.reduce(parts, zeroOffset, (sum, part) => sum + part.byteLength)
  const merged = new Uint8Array(totalBytes)
  Array.reduce(parts, zeroOffset, (offset, part) => {
    merged.set(part, offset)
    return offset + part.byteLength
  })
  return merged
}

export const encodeSshUint32 = (value: number): Uint8Array => {
  const buffer = new Uint8Array(uint32ByteLength)
  new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength).setUint32(zeroOffset, value, false)
  return buffer
}

export const encodeSshString = (bytes: Uint8Array): Uint8Array =>
  concatByteArrays([encodeSshUint32(bytes.byteLength), bytes])

export const encodeOpenSshEd25519PublicKeyBlob = (publicKeyBytes: Uint8Array): Uint8Array =>
  concatByteArrays([encodeSshString(openSshKeyTypeBytes), encodeSshString(publicKeyBytes)])

export const formatOpenSshPublicKeyLine = (publicKeyBytes: Uint8Array, comment = defaultPublicKeyComment): string => {
  const blob = encodeOpenSshEd25519PublicKeyBlob(publicKeyBytes)
  return `${sshKeyTypeName} ${Base64.encode(blob)} ${comment}`
}

export const bytesEqual = (left: Uint8Array, right: Uint8Array): boolean =>
  left.byteLength === right.byteLength && left.every((byte, index) => byte === right[index])

const readSshUint32 = (bytes: Uint8Array, offset: number): Effect.Effect<CursorResult<number>, GitSignKeyError> => {
  if (offset < zeroOffset || bytes.byteLength - offset < uint32ByteLength) {
    return failKey('MalformedKey', 'Truncated uint32 field in OpenSSH private key')
  }
  const value = new DataView(bytes.buffer, bytes.byteOffset + offset, uint32ByteLength).getUint32(zeroOffset, false)
  return Effect.succeed({ nextOffset: offset + uint32ByteLength, value })
}

const readSshString = (bytes: Uint8Array, offset: number): Effect.Effect<CursorResult<Uint8Array>, GitSignKeyError> =>
  Effect.gen(function* () {
    const lengthResult = yield* readSshUint32(bytes, offset)
    const remaining = bytes.byteLength - lengthResult.nextOffset
    if (lengthResult.value > remaining) {
      return yield* failKey('MalformedKey', 'Truncated byte string in OpenSSH private key')
    }
    const endOffset = lengthResult.nextOffset + lengthResult.value
    return {
      nextOffset: endOffset,
      value: bytes.subarray(lengthResult.nextOffset, endOffset),
    }
  })

const decodeStrictUtf8 = (bytes: Uint8Array, label: string): Effect.Effect<string, GitSignKeyError> =>
  Effect.try({
    catch: () => new GitSignKeyError({ code: 'MalformedKey', reason: `Invalid UTF-8 in ${label}` }),
    try: () => utf8Decoder.decode(bytes),
  })

const readSshUtf8String = (
  bytes: Uint8Array,
  offset: number,
  label: string,
): Effect.Effect<CursorResult<string>, GitSignKeyError> =>
  Effect.gen(function* () {
    const raw = yield* readSshString(bytes, offset)
    const decoded = yield* decodeStrictUtf8(raw.value, label)
    return { nextOffset: raw.nextOffset, value: decoded }
  })

const extractStrictPemBlock = (
  normalized: string,
  beginMarker: string,
  endMarker: string,
): Effect.Effect<Uint8Array, GitSignKeyError> => {
  const lines = String.split(normalized, '\n')
  if (lines.length < pemMinLineCount) {
    return failKey('MalformedKey', 'PEM block is incomplete')
  }
  const firstLine = lines[zeroOffset]
  const lastLine = lines[lines.length - oneStep]
  if (firstLine !== beginMarker || lastLine !== endMarker) {
    return failKey('MalformedKey', 'PEM block must contain a single valid header and footer')
  }
  const bodyLines = lines.slice(oneStep, lines.length - oneStep)
  if (Array.isReadonlyArrayEmpty(bodyLines) || !Array.every(bodyLines, (line) => base64LinePattern.test(line))) {
    return failKey('MalformedKey', 'PEM block contains invalid base64 content')
  }
  const decoded = Base64.decode(bodyLines.join(''))
  if (Result.isFailure(decoded) || decoded.success.byteLength === zeroOffset) {
    return failKey('MalformedKey', 'PEM block failed base64 decoding')
  }
  return Effect.succeed(decoded.success)
}

const validateOpenSshPadding = (paddingBytes: Uint8Array): Effect.Effect<void, GitSignKeyError> => {
  if (paddingBytes.byteLength >= sshCipherBlockSize) {
    return failKey('MalformedKey', 'OpenSSH private key padding exceeds cipher block size')
  }
  if (!paddingBytes.every((byte, index) => byte === index + oneStep)) {
    return failKey('MalformedKey', 'OpenSSH private key padding bytes are invalid')
  }
  return Effect.void
}

const parseOpenSshPublicBlob = (blob: Uint8Array): Effect.Effect<Uint8Array, GitSignKeyError> =>
  Effect.gen(function* () {
    const keyType = yield* readSshUtf8String(blob, zeroOffset, 'OpenSSH public key type')
    if (keyType.value !== sshKeyTypeName) {
      return yield* failKey('UnsupportedKeyType', 'Only Ed25519 OpenSSH private keys are supported')
    }
    const publicKey = yield* readSshString(blob, keyType.nextOffset)
    if (publicKey.value.byteLength !== ed25519KeyByteLength || publicKey.nextOffset !== blob.byteLength) {
      return yield* failKey('MalformedKey', 'Malformed Ed25519 public key blob in OpenSSH private key')
    }
    return publicKey.value
  })

const parseOpenSshPrivateSection = (
  section: Uint8Array,
  expectedPublicKey: Uint8Array,
): Effect.Effect<Uint8Array, GitSignKeyError> =>
  Effect.gen(function* () {
    if (section.byteLength % sshCipherBlockSize !== zeroOffset) {
      return yield* failKey('MalformedKey', 'OpenSSH private key section is not aligned to cipher block size')
    }
    const checkInt1 = yield* readSshUint32(section, zeroOffset)
    const checkInt2 = yield* readSshUint32(section, checkInt1.nextOffset)
    if (checkInt1.value !== checkInt2.value) {
      return yield* failKey('MalformedKey', 'OpenSSH private key check integers do not match')
    }
    const keyType = yield* readSshUtf8String(section, checkInt2.nextOffset, 'OpenSSH private key type')
    if (keyType.value !== sshKeyTypeName) {
      return yield* failKey('UnsupportedKeyType', 'Only Ed25519 OpenSSH private keys are supported')
    }
    const privatePub = yield* readSshString(section, keyType.nextOffset)
    const privateKeypair = yield* readSshString(section, privatePub.nextOffset)
    if (
      privatePub.value.byteLength !== ed25519KeyByteLength ||
      !bytesEqual(privatePub.value, expectedPublicKey) ||
      privateKeypair.value.byteLength !== ed25519PrivateKeypairByteLength
    ) {
      return yield* failKey('MalformedKey', 'OpenSSH Ed25519 private key material is inconsistent')
    }
    const seed = privateKeypair.value.slice(zeroOffset, ed25519KeyByteLength)
    const embeddedPub = privateKeypair.value.slice(ed25519KeyByteLength, ed25519PrivateKeypairByteLength)
    if (!bytesEqual(embeddedPub, expectedPublicKey)) {
      return yield* failKey('MalformedKey', 'OpenSSH Ed25519 keypair public key does not match header public key')
    }
    const comment = yield* readSshUtf8String(section, privateKeypair.nextOffset, 'OpenSSH private key comment')
    yield* validateOpenSshPadding(section.subarray(comment.nextOffset))
    return seed
  })

const buildParsedGitSignKey = (
  seed: Uint8Array,
  publicKeyBytes: Uint8Array,
): Effect.Effect<ParsedGitSignKey, GitSignKeyError> =>
  decodeValidatedKeyPair({ publicKeyBytes: Uint8Array.from(publicKeyBytes), seed: Uint8Array.from(seed) }).pipe(
    Effect.mapError(() => new GitSignKeyError({ code: 'MalformedKey', reason: 'Invalid Ed25519 key byte length' })),
    Effect.map((validated) => ({
      publicKeyBlob: encodeOpenSshEd25519PublicKeyBlob(validated.publicKeyBytes),
      publicKeyBytes: validated.publicKeyBytes,
      publicKeyLine: formatOpenSshPublicKeyLine(validated.publicKeyBytes),
      seed: validated.seed,
    })),
  )

const derivePublicKeyBytes = (seed: Uint8Array): Effect.Effect<Uint8Array, GitSignKeyError, Signature.Signature> =>
  Effect.gen(function* () {
    const signatureService = yield* Signature.Signature
    const privateKey = yield* Signature.privateKey(Signature.ed25519, seed).pipe(
      Effect.mapError(() => new GitSignKeyError({ code: 'CryptoFailure', reason: 'Failed to import Ed25519 seed' })),
    )
    const publicKey = yield* signatureService
      .publicKeyOf(privateKey)
      .pipe(
        Effect.mapError(
          () => new GitSignKeyError({ code: 'CryptoFailure', reason: 'Failed to derive Ed25519 public key' }),
        ),
      )
    return yield* Signature.toBytes(publicKey).pipe(
      Effect.mapError(
        () => new GitSignKeyError({ code: 'CryptoFailure', reason: 'Failed to export Ed25519 public key' }),
      ),
    )
  })

interface OpenSshEnvelope {
  publicBlob: Uint8Array
  privateSection: Uint8Array
}

const parseOpenSshEnvelope = (decoded: Uint8Array): Effect.Effect<OpenSshEnvelope, GitSignKeyError> =>
  Effect.gen(function* () {
    const magicEnd = openSshMagicBytes.byteLength
    if (decoded.byteLength < magicEnd || !bytesEqual(decoded.subarray(zeroOffset, magicEnd), openSshMagicBytes)) {
      return yield* failKey('MalformedKey', 'Invalid OpenSSH private key magic header')
    }
    const cipher = yield* readSshUtf8String(decoded, magicEnd, 'OpenSSH ciphername')
    const kdf = yield* readSshUtf8String(decoded, cipher.nextOffset, 'OpenSSH kdfname')
    const kdfOptions = yield* readSshString(decoded, kdf.nextOffset)
    const keyCount = yield* readSshUint32(decoded, kdfOptions.nextOffset)
    if (cipher.value !== 'none' || kdf.value !== 'none') {
      return yield* failKey('EncryptedKey', 'Encrypted OpenSSH private keys are not supported')
    }
    yield* decodeOpenSshHeader({
      cipherName: cipher.value,
      kdfName: kdf.value,
      keyCount: keyCount.value,
    }).pipe(
      Effect.mapError(() => new GitSignKeyError({ code: 'MalformedKey', reason: 'OpenSSH key must contain one key' })),
    )
    if (kdfOptions.value.byteLength !== zeroOffset) {
      return yield* failKey('MalformedKey', 'Unencrypted OpenSSH private key must have empty kdfoptions')
    }
    const publicBlob = yield* readSshString(decoded, keyCount.nextOffset)
    const privateSection = yield* readSshString(decoded, publicBlob.nextOffset)
    if (privateSection.nextOffset !== decoded.byteLength) {
      return yield* failKey('MalformedKey', 'Unexpected trailing bytes in OpenSSH private key')
    }
    return { privateSection: privateSection.value, publicBlob: publicBlob.value }
  })

const parseOpenSshPrivateKey = (
  normalized: string,
): Effect.Effect<ParsedGitSignKey, GitSignKeyError, Signature.Signature> =>
  Effect.gen(function* () {
    const decoded = yield* extractStrictPemBlock(normalized, openSshBeginMarker, openSshEndMarker)
    const envelope = yield* parseOpenSshEnvelope(decoded)
    const publicKeyBytes = yield* parseOpenSshPublicBlob(envelope.publicBlob)
    const seed = yield* parseOpenSshPrivateSection(envelope.privateSection, publicKeyBytes)
    const derivedPublicKey = yield* derivePublicKeyBytes(seed)
    if (!bytesEqual(derivedPublicKey, publicKeyBytes)) {
      return yield* failKey('MalformedKey', 'OpenSSH Ed25519 seed does not match its embedded public key')
    }
    return yield* buildParsedGitSignKey(seed, publicKeyBytes)
  })

const readDerTlv = (bytes: Uint8Array, offset: number): Effect.Effect<DerTlv, GitSignKeyError> => {
  if (offset < zeroOffset || bytes.byteLength - offset < twoSteps) {
    return failKey('MalformedKey', 'Truncated ASN.1 DER element in PKCS#8 key')
  }
  const tag = bytes[offset]
  const lengthByte = bytes[offset + oneStep]
  if (Predicate.isNullish(tag) || Predicate.isNullish(lengthByte)) {
    return failKey('MalformedKey', 'Truncated ASN.1 DER header in PKCS#8 key')
  }
  if (lengthByte < derLongLengthFlag) {
    const contentOffset = offset + twoSteps
    const endOffset = contentOffset + lengthByte
    return endOffset <= bytes.byteLength
      ? Effect.succeed({ contentLength: lengthByte, contentOffset, endOffset, tag })
      : failKey('MalformedKey', 'ASN.1 DER element length exceeds PKCS#8 buffer')
  }
  const lengthOctetCount = lengthByte - derLongLengthFlag
  if (
    lengthOctetCount === zeroOffset ||
    lengthOctetCount > maxDerLengthBytes ||
    bytes.byteLength - (offset + twoSteps) < lengthOctetCount
  ) {
    return failKey('MalformedKey', 'Invalid ASN.1 DER long-form length in PKCS#8 key')
  }
  const lengthSlice = bytes.subarray(offset + twoSteps, offset + twoSteps + lengthOctetCount)
  const contentLength = Array.reduce(lengthSlice, zeroOffset, (acc, octet) => acc * byteBase + octet)
  const contentOffset = offset + twoSteps + lengthOctetCount
  const endOffset = contentOffset + contentLength
  return endOffset <= bytes.byteLength
    ? Effect.succeed({ contentLength, contentOffset, endOffset, tag })
    : failKey('MalformedKey', 'ASN.1 DER element length exceeds PKCS#8 buffer')
}

const validatePkcs8AlgorithmId = (derBytes: Uint8Array): Effect.Effect<void, GitSignKeyError> =>
  Effect.gen(function* () {
    const outer = yield* readDerTlv(derBytes, zeroOffset)
    if (outer.tag !== derSequenceTag || outer.endOffset !== derBytes.byteLength) {
      return yield* failKey('MalformedKey', 'PKCS#8 DER must be a single ASN.1 SEQUENCE')
    }
    const version = yield* readDerTlv(derBytes, outer.contentOffset)
    const versionByte = derBytes[version.contentOffset]
    if (
      version.tag !== derIntegerTag ||
      version.contentLength !== pkcs8VersionLength ||
      (versionByte !== pkcs8VersionZero && versionByte !== pkcs8VersionOne)
    ) {
      return yield* failKey('MalformedKey', 'PKCS#8 private key version is invalid')
    }
    const algorithmId = yield* readDerTlv(derBytes, version.endOffset)
    if (algorithmId.tag !== derSequenceTag) {
      return yield* failKey('MalformedKey', 'PKCS#8 AlgorithmIdentifier must be an ASN.1 SEQUENCE')
    }
    const algorithmIdBytes = derBytes.subarray(version.endOffset, algorithmId.endOffset)
    if (bytesEqual(algorithmIdBytes, ed25519AlgorithmIdDer)) {
      return yield* Effect.void
    }
    const firstChild = yield* readDerTlv(derBytes, algorithmId.contentOffset)
    if (firstChild.tag === derOidTag) {
      return yield* failKey('UnsupportedKeyType', 'PKCS#8 private key is not an Ed25519 key')
    }
    return yield* failKey('MalformedKey', 'Malformed PKCS#8 AlgorithmIdentifier')
  })

const parsePkcs8PrivateKey = (
  normalized: string,
): Effect.Effect<ParsedGitSignKey, GitSignKeyError, Signature.Signature> =>
  Effect.gen(function* () {
    const derBytes = yield* extractStrictPemBlock(normalized, pkcs8BeginMarker, pkcs8EndMarker)
    yield* validatePkcs8AlgorithmId(derBytes)
    const privateKey = yield* KeyFormat.decodePrivate(
      KeyFormat.pem(KeyFormat.pkcs8),
      Signature.ed25519,
      normalized,
    ).pipe(
      Effect.mapError(
        () => new GitSignKeyError({ code: 'MalformedKey', reason: 'Invalid PKCS#8 Ed25519 private key' }),
      ),
    )
    const seed = yield* Signature.toBytes(privateKey).pipe(
      Effect.mapError(() => new GitSignKeyError({ code: 'CryptoFailure', reason: 'Failed to extract Ed25519 seed' })),
    )
    const publicKeyBytes = yield* derivePublicKeyBytes(seed)
    return yield* buildParsedGitSignKey(seed, publicKeyBytes)
  })

export const parseGitSignPrivateKey = (
  rawKey: string,
): Effect.Effect<ParsedGitSignKey, GitSignKeyError, Signature.Signature> =>
  Effect.gen(function* () {
    const trimmed = yield* decodeNonEmptyKeyText(rawKey).pipe(
      Effect.mapError(() => new GitSignKeyError({ code: 'MalformedKey', reason: 'Private key must not be empty' })),
    )
    const normalized = String.replaceAll('\r', '')(trimmed)
    if (String.includes(encryptedPkcs8Marker)(normalized) || String.includes(legacyEncryptedMarker)(normalized)) {
      return yield* failKey('EncryptedKey', 'Encrypted private keys are not supported')
    }
    if (String.startsWith(openSshBeginMarker)(normalized)) {
      return yield* parseOpenSshPrivateKey(normalized)
    }
    if (String.startsWith(pkcs8BeginMarker)(normalized)) {
      return yield* parsePkcs8PrivateKey(normalized)
    }
    if (Array.some(unsupportedPemMarkers, (marker) => String.includes(marker)(normalized))) {
      return yield* failKey('UnsupportedKeyType', 'Only Ed25519 private keys are supported')
    }
    return yield* failKey('MalformedKey', 'Private key must be an unencrypted OpenSSH or PKCS#8 Ed25519 PEM key')
  })
