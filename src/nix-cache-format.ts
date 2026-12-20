import { Array, Data, Effect, Option, Order, Predicate, Record, Schema, String } from 'effect'
import type { Signature } from 'effect/crypto'

import { signNixFingerprint } from './nix-cache-signing.ts'
import type { NixSigningKeyError, ParsedNixSigningKey } from './nix-cache-signing.ts'

const nixStorePrefix = '/nix/store/'
const narPathPrefix = 'nar/'
const sliceStart = 0
const leadingSlashLength = 1
const colonStep = 1
const minNonNegative = 0

const nixNarinfoKeyPattern = /^(?<storeHash>[0-9a-df-np-sv-z]{32})\.narinfo$/u
const nixNarFilenamePattern = /^[0-9A-Za-z_-]+\.nar(?:\.(?:xz|zst|bz2|gz|lz4|lzip|br))?$/u
const nixStoreEntryBasenamePattern = /^(?<storeHash>[0-9a-df-np-sv-z]{32})-[A-Za-z0-9+._?=-]+$/u
const nixStorePathPattern = /^\/nix\/store\/(?<storeHash>[0-9a-df-np-sv-z]{32})-[A-Za-z0-9+._?=-]+$/u
const nixNarHashPattern = /^(?:sha256:[0-9a-df-np-sv-z]{52}|sha256:[0-9a-f]{64}|sha256-[A-Za-z0-9+/]{43}=)$/u
const decimalIntegerPattern = /^\d+$/u
const lineSplitPattern = /\r?\n/u
const whitespaceSplitPattern = /\s+/u

const decodeNonNegativeInt = Schema.decodeUnknownOption(Schema.NumberFromString.check(Schema.isInt()))

export class NixCacheFormatError extends Data.TaggedError('NixCacheFormatError')<{
  reason: string
}> {}

export type NixCacheObjectTarget = Data.TaggedEnum<{
  CacheInfo: {
    key: 'nix-cache-info'
  }
  NarInfo: {
    key: string
    storeHash: string
  }
  Nar: {
    key: string
  }
}>

export const makeNixCacheObjectTarget = Data.taggedEnum<NixCacheObjectTarget>()

export const resolveNixCacheObjectTarget = (pathname: string): Option.Option<NixCacheObjectTarget> => {
  if (!String.startsWith('/')(pathname)) {
    return Option.none()
  }
  const key = String.slice(leadingSlashLength)(pathname)
  if (key === 'nix-cache-info') {
    return Option.some(makeNixCacheObjectTarget.CacheInfo({ key: 'nix-cache-info' }))
  }
  const narinfoMatch = nixNarinfoKeyPattern.exec(key)
  const matchedStoreHash = narinfoMatch?.groups?.['storeHash']
  if (Predicate.isNotNullish(matchedStoreHash)) {
    return Option.some(makeNixCacheObjectTarget.NarInfo({ key, storeHash: matchedStoreHash }))
  }
  if (String.startsWith(narPathPrefix)(key)) {
    const filename = String.slice(narPathPrefix.length)(key)
    if (nixNarFilenamePattern.test(filename)) {
      return Option.some(makeNixCacheObjectTarget.Nar({ key }))
    }
  }
  return Option.none()
}

const parseLineEntry = (line: string): Option.Option<[string, string]> => {
  const colonIndex = String.indexOf(':')(line)
  if (Option.isNone(colonIndex)) {
    return Option.none()
  }
  const key = String.trim(String.slice(sliceStart, colonIndex.value)(line))
  const value = String.trim(String.slice(colonIndex.value + colonStep)(line))
  if (String.isEmpty(key)) {
    return Option.none()
  }
  return Option.some([key, value])
}

const parseColonLines = (
  rawText: string,
  emptyReason: string,
  malformedReason: string,
): Effect.Effect<[string, string][], NixCacheFormatError> => {
  const rawLines = Array.filter(String.split(rawText, lineSplitPattern), (line) => !String.isEmpty(String.trim(line)))
  if (!Array.isReadonlyArrayNonEmpty(rawLines)) {
    return Effect.fail(new NixCacheFormatError({ reason: emptyReason }))
  }
  return Effect.forEach(rawLines, (line) => {
    const parsed = parseLineEntry(line)
    if (Option.isNone(parsed)) {
      return Effect.fail(new NixCacheFormatError({ reason: malformedReason }))
    }
    return Effect.succeed(parsed.value)
  })
}

const validateCacheInfoEntry = ([key, value]: [string, string]): Effect.Effect<void, NixCacheFormatError> => {
  if (key === 'StoreDir') {
    return Effect.void
  }
  if (key === 'WantMassQuery') {
    return value === '0' || value === '1'
      ? Effect.void
      : Effect.fail(new NixCacheFormatError({ reason: 'WantMassQuery must be 0 or 1' }))
  }
  if (key === 'Priority') {
    const parsedPriority = decodeNonNegativeInt(value)
    return decimalIntegerPattern.test(value) && Option.isSome(parsedPriority) && parsedPriority.value >= minNonNegative
      ? Effect.void
      : Effect.fail(new NixCacheFormatError({ reason: 'Priority must be a non-negative integer' }))
  }
  return Effect.fail(new NixCacheFormatError({ reason: `Unsupported nix-cache-info field: ${key}` }))
}

export const parseAndValidateNixCacheInfo = (rawText: string): Effect.Effect<string, NixCacheFormatError> =>
  Effect.gen(function* () {
    const entries = yield* parseColonLines(rawText, 'Empty nix-cache-info body', 'Malformed nix-cache-info line')
    const fields = Record.fromEntries(entries)
    if (fields['StoreDir'] !== '/nix/store') {
      return yield* Effect.fail(new NixCacheFormatError({ reason: 'nix-cache-info must specify StoreDir: /nix/store' }))
    }
    yield* Effect.forEach(entries, validateCacheInfoEntry, { discard: true })
    const normalizedLines = [
      'StoreDir: /nix/store',
      ...(Predicate.isNotNullish(fields['WantMassQuery']) ? [`WantMassQuery: ${fields['WantMassQuery']}`] : []),
      ...(Predicate.isNotNullish(fields['Priority']) ? [`Priority: ${fields['Priority']}`] : []),
    ]
    return `${normalizedLines.join('\n')}\n`
  })

export interface NarinfoFingerprintInput {
  storePath: string
  narHash: string
  narSize: string
  references: string[]
}

export const computeNarinfoFingerprint = ({
  narHash,
  narSize,
  references,
  storePath,
}: NarinfoFingerprintInput): string => {
  const fullReferences = Array.map(references, (ref) =>
    String.startsWith(nixStorePrefix)(ref) ? ref : `${nixStorePrefix}${ref}`,
  )
  const sortedReferences = Array.sort(fullReferences, Order.String)
  return `1;${storePath};${narHash};${narSize};${sortedReferences.join(',')}`
}

const parseReferencesField = (value: string): Effect.Effect<string[], NixCacheFormatError> => {
  const trimmed = String.trim(value)
  if (String.isEmpty(trimmed)) {
    return Effect.succeed([])
  }
  const tokens = Array.filter(String.split(trimmed, whitespaceSplitPattern), (token) => !String.isEmpty(token))
  const allValid = Array.every(tokens, (token) => nixStoreEntryBasenamePattern.test(token))
  return allValid
    ? Effect.succeed(tokens)
    : Effect.fail(new NixCacheFormatError({ reason: 'Invalid store reference in References field' }))
}

interface ValidatedNarinfoFields {
  narHash: string
  narSize: string
  references: string[]
  storePath: string
}

const validateNarinfoStorePath = (
  storePath: string | undefined,
  expectedStoreHash: string,
): Effect.Effect<string, NixCacheFormatError> => {
  if (Predicate.isNullish(storePath)) {
    return Effect.fail(new NixCacheFormatError({ reason: 'Missing required narinfo field: StorePath' }))
  }
  const storePathMatch = nixStorePathPattern.exec(storePath)
  const matchedHash = storePathMatch?.groups?.['storeHash']
  if (Predicate.isNullish(matchedHash) || matchedHash !== expectedStoreHash) {
    return Effect.fail(new NixCacheFormatError({ reason: 'StorePath is invalid or does not match narinfo hash' }))
  }
  return Effect.succeed(storePath)
}

const validateNarinfoUrl = (url: string | undefined): Effect.Effect<void, NixCacheFormatError> => {
  if (Predicate.isNullish(url) || !String.startsWith(narPathPrefix)(url)) {
    return Effect.fail(new NixCacheFormatError({ reason: 'Missing or invalid narinfo field: URL' }))
  }
  const narFilename = String.slice(narPathPrefix.length)(url)
  return nixNarFilenamePattern.test(narFilename)
    ? Effect.void
    : Effect.fail(new NixCacheFormatError({ reason: 'Invalid NAR filename in narinfo URL field' }))
}

const validateRequiredNarinfoFields = (
  singleFields: Record<string, string>,
  expectedStoreHash: string,
): Effect.Effect<ValidatedNarinfoFields, NixCacheFormatError> =>
  Effect.gen(function* () {
    const storePath = yield* validateNarinfoStorePath(singleFields['StorePath'], expectedStoreHash)
    yield* validateNarinfoUrl(singleFields['URL'])
    const narHash = singleFields['NarHash']
    if (Predicate.isNullish(narHash) || !nixNarHashPattern.test(narHash)) {
      return yield* Effect.fail(new NixCacheFormatError({ reason: 'Missing or invalid narinfo field: NarHash' }))
    }
    const narSize = singleFields['NarSize']
    const parsedNarSize = Predicate.isNotNullish(narSize) ? decodeNonNegativeInt(narSize) : Option.none()
    if (
      Predicate.isNullish(narSize) ||
      !decimalIntegerPattern.test(narSize) ||
      Option.isNone(parsedNarSize) ||
      parsedNarSize.value < minNonNegative
    ) {
      return yield* Effect.fail(new NixCacheFormatError({ reason: 'Missing or invalid narinfo field: NarSize' }))
    }
    const references = yield* parseReferencesField(singleFields['References'] ?? '')
    return { narHash, narSize, references, storePath }
  })

export interface SignNarinfoInput {
  expectedStoreHash: string
  rawText: string
  signingKey: ParsedNixSigningKey
}

export const parseAndSignNarinfo = ({
  expectedStoreHash,
  rawText,
  signingKey,
}: SignNarinfoInput): Effect.Effect<string, NixCacheFormatError | NixSigningKeyError, Signature.Signature> =>
  Effect.gen(function* () {
    const parsedLines = yield* parseColonLines(rawText, 'Empty narinfo body', 'Malformed narinfo line')
    const singleFields = Record.fromEntries(Array.filter(parsedLines, ([key]) => key !== 'Sig'))
    const validated = yield* validateRequiredNarinfoFields(singleFields, expectedStoreHash)
    const fingerprint = computeNarinfoFingerprint(validated)
    const signature = yield* signNixFingerprint(signingKey, fingerprint)
    const sigKeyPrefix = `${signingKey.keyName}:`
    const preservedLines = Array.filter(
      parsedLines,
      ([key, value]) => !(key === 'Sig' && String.startsWith(sigKeyPrefix)(value)),
    )
    // Nix's NarInfo parser requires ": " on every field line, including empty `References: `.
    const outputLines = [...Array.map(preservedLines, ([key, value]) => `${key}: ${value}`), `Sig: ${signature}`]
    return `${outputLines.join('\n')}\n`
  })
