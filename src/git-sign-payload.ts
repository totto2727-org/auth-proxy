import { Array, Data, Effect, Match, Option, Predicate, Schema, String } from 'effect'

import { makeDomainProxyError } from './proxy.ts'
import type { DomainProxyError } from './proxy.ts'

export const maxGitSignPayloadBytes = 1_048_576
export const gitSignNamespace = 'git'
export const defaultGitSignAllowedEmail = '2000.0727.hayato+ai@gmail.com'

const zeroLength = 0
const oneStep = 1
const twoSteps = 2
const exactTagHeaderLineCount = 4
const lfByte = 10
const crByte = 13
const nulByte = 0
const maxControlCharCode = 32
const delCharCode = 127
const disallowedTagNameChars = new Set(['~', '^', ':', '?', '*', '[', '\\'])

const hexHashPattern = /^tree (?<hash>[0-9a-f]{40}|[0-9a-f]{64})$/u
const parentHashPattern = /^parent (?<hash>[0-9a-f]{40}|[0-9a-f]{64})$/u
const objectHashPattern = /^object (?<hash>[0-9a-f]{40}|[0-9a-f]{64})$/u
const tagTypePattern = /^type (?<objectType>commit|tree|blob|tag)$/u
const extraHeaderPattern = /^(?<name>[A-Za-z][A-Za-z0-9-]*) (?<value>.*)$/u
const gitIdentPattern =
  /^(?<name>[^<>\r\n\0]+?) <(?<email>[^<>\s\r\n\0]+)> (?<timestamp>\d+) (?<tz>[+-](?:[01]\d|2[0-3])[0-5]\d)$/u
const allowedEmailPattern = /^[^<>\s@]+@[^<>\s@]+$/u
const commitReservedHeaders = new Set(['tree', 'parent', 'author', 'committer'])

const utf8Decoder = new TextDecoder('utf-8', { fatal: true })

const GitTagObjectTypeSchema = Schema.Literals(['commit', 'tree', 'blob', 'tag'])
const AllowedEmailValueSchema = Schema.String.check(Schema.isPattern(allowedEmailPattern))
const AllowedEmailSchema = Schema.Trim.pipe(Schema.decodeTo(AllowedEmailValueSchema))

const decodeGitTagObjectTypeOption = Schema.decodeUnknownOption(GitTagObjectTypeSchema)
const decodeAllowedEmail = Schema.decodeEffect(AllowedEmailSchema)

export type GitTagObjectType = typeof GitTagObjectTypeSchema.Type

export class GitSignPayloadError extends Data.TaggedError('GitSignPayloadError')<{
  reason: string
}> {}

export type GitSignPayload = Data.TaggedEnum<{
  Commit: {
    committerEmail: string
    parentHashes: string[]
    rawBytes: Uint8Array
    treeHash: string
  }
  Tag: {
    objectHash: string
    objectType: GitTagObjectType
    rawBytes: Uint8Array
    tagName: string
    taggerEmail: string
  }
}>

export const makeGitSignPayload = Data.taggedEnum<GitSignPayload>()

export const extractSignerEmail = (payload: GitSignPayload): string =>
  Match.value(payload).pipe(
    Match.tagsExhaustive({
      Commit: ({ committerEmail }) => committerEmail,
      Tag: ({ taggerEmail }) => taggerEmail,
    }),
  )

export const validateGitSignNamespace = (
  headerValue: string | undefined,
): Effect.Effect<typeof gitSignNamespace, GitSignPayloadError> => {
  if (Predicate.isNullish(headerValue)) {
    return Effect.succeed(gitSignNamespace)
  }
  if (String.trim(headerValue) === gitSignNamespace) {
    return Effect.succeed(gitSignNamespace)
  }
  return Effect.fail(
    new GitSignPayloadError({
      reason: 'Invalid X-Git-Sign-Namespace header; only "git" is allowed',
    }),
  )
}

export const parseAllowedEmails = (raw: string | undefined): Effect.Effect<string[], DomainProxyError> =>
  Effect.gen(function* () {
    if (Predicate.isNullish(raw) || String.isEmpty(String.trim(raw))) {
      return [defaultGitSignAllowedEmail]
    }
    const candidates = Array.filter(
      Array.map(String.split(raw, ','), (entry) => String.toLowerCase(String.trim(entry))),
      (entry) => !String.isEmpty(entry),
    )
    if (Array.isReadonlyArrayEmpty(candidates)) {
      return yield* Effect.fail(
        makeDomainProxyError.ProxyConfigInvalid({
          reason: 'GIT_SIGN_ALLOWED_EMAILS must contain at least one valid email address',
        }),
      )
    }
    return yield* Effect.forEach(candidates, (email) =>
      decodeAllowedEmail(email).pipe(
        Effect.mapError(() =>
          makeDomainProxyError.ProxyConfigInvalid({
            reason: 'GIT_SIGN_ALLOWED_EMAILS contains an invalid email address',
          }),
        ),
      ),
    )
  })

export const isAllowedSignerEmail = (email: string, allowedEmails: string[]): boolean =>
  Array.contains(allowedEmails, String.toLowerCase(String.trim(email)))

const failPayload = (reason: string): Effect.Effect<never, GitSignPayloadError> =>
  Effect.fail(new GitSignPayloadError({ reason }))

const parseGitIdent = (line: string, headerName: string): Effect.Effect<string, GitSignPayloadError> => {
  const prefix = `${headerName} `
  if (!String.startsWith(prefix)(line)) {
    return failPayload(`Missing or malformed ${headerName} header`)
  }
  const value = String.slice(prefix.length)(line)
  const match = gitIdentPattern.exec(value)
  const name = match?.groups?.['name']
  const email = match?.groups?.['email']
  if (
    Predicate.isNullish(name) ||
    Predicate.isNullish(email) ||
    String.isEmpty(String.trim(name)) ||
    String.isEmpty(email)
  ) {
    return failPayload(`Malformed ${headerName} identity header`)
  }
  return Effect.succeed(String.toLowerCase(String.trim(email)))
}

const isValidGitTagName = (tagName: string): boolean => {
  if (
    String.isEmpty(tagName) ||
    String.startsWith('/')(tagName) ||
    String.endsWith('/')(tagName) ||
    String.endsWith('.')(tagName) ||
    String.endsWith('.lock')(tagName) ||
    String.includes('//')(tagName) ||
    String.includes('..')(tagName) ||
    String.includes('@{')(tagName)
  ) {
    return false
  }
  const indices = Array.makeBy(tagName.length, (index) => index)
  return Array.every(indices, (index) => {
    const code = tagName.codePointAt(index)
    const char = tagName.charAt(index)
    return (
      Predicate.isNotNullish(code) &&
      code > maxControlCharCode &&
      code !== delCharCode &&
      !disallowedTagNameChars.has(char)
    )
  })
}

const parseParentHashes = (
  lines: string[],
  expectedHashLength: number,
): Effect.Effect<{ nextIndex: number; parentHashes: string[] }, GitSignPayloadError> => {
  const parentLines = Array.takeWhile(lines.slice(oneStep), (line) => String.startsWith('parent ')(line))
  return Effect.forEach(parentLines, (line) => {
    const match = parentHashPattern.exec(line)
    const hash = match?.groups?.['hash']
    if (Predicate.isNullish(hash) || hash.length !== expectedHashLength) {
      return failPayload('Malformed or mismatched parent hash in commit payload')
    }
    return Effect.succeed(hash)
  }).pipe(
    Effect.map((parentHashes) => ({
      nextIndex: oneStep + parentHashes.length,
      parentHashes,
    })),
  )
}

const validateExtraCommitHeaderLine = (
  hasExtraHeader: boolean,
  line: string,
): Effect.Effect<boolean, GitSignPayloadError> => {
  if (String.startsWith(' ')(line)) {
    return hasExtraHeader
      ? Effect.succeed(true)
      : failPayload('Unexpected continuation line immediately after committer header')
  }
  const match = extraHeaderPattern.exec(line)
  const rawName = match?.groups?.['name']
  if (Predicate.isNullish(rawName)) {
    return failPayload('Malformed optional header in commit payload')
  }
  const lowerName = String.toLowerCase(rawName)
  if (lowerName === 'gpgsig' || String.startsWith('gpgsig')(lowerName)) {
    return failPayload('Commit payload must not already contain a gpgsig header')
  }
  if (commitReservedHeaders.has(lowerName)) {
    return failPayload(`Duplicate or misplaced commit header: ${lowerName}`)
  }
  return Effect.succeed(true)
}

const initialExtraHeaderState: Effect.Effect<boolean, GitSignPayloadError> = Effect.succeed(false)

const validateExtraCommitHeaders = (extraLines: string[]): Effect.Effect<void, GitSignPayloadError> =>
  Array.reduce(extraLines, initialExtraHeaderState, (acc, line) =>
    Effect.flatMap(acc, (hasExtraHeader) => validateExtraCommitHeaderLine(hasExtraHeader, line)),
  ).pipe(Effect.asVoid)

const parseCommitPayload = (
  lines: string[],
  rawBytes: Uint8Array,
): Effect.Effect<GitSignPayload, GitSignPayloadError> =>
  Effect.gen(function* () {
    const treeLine = lines[zeroLength]
    const treeMatch = Predicate.isNotNullish(treeLine) ? hexHashPattern.exec(treeLine) : undefined
    const treeHash = treeMatch?.groups?.['hash']
    if (Predicate.isNullish(treeHash)) {
      return yield* failPayload('Malformed tree header in commit payload')
    }
    const { nextIndex, parentHashes } = yield* parseParentHashes(lines, treeHash.length)
    const authorLine = lines[nextIndex]
    const committerLine = lines[nextIndex + oneStep]
    if (Predicate.isNullish(authorLine) || Predicate.isNullish(committerLine)) {
      return yield* failPayload('Commit payload must include author and committer headers')
    }
    yield* parseGitIdent(authorLine, 'author')
    const committerEmail = yield* parseGitIdent(committerLine, 'committer')
    yield* validateExtraCommitHeaders(lines.slice(nextIndex + twoSteps))
    return makeGitSignPayload.Commit({
      committerEmail,
      parentHashes,
      rawBytes,
      treeHash,
    })
  })

const parseTagPayload = (lines: string[], rawBytes: Uint8Array): Effect.Effect<GitSignPayload, GitSignPayloadError> =>
  Effect.gen(function* () {
    if (lines.length !== exactTagHeaderLineCount) {
      return yield* failPayload('Annotated tag payload must have exactly object, type, tag, and tagger headers')
    }
    const [objectLine = '', typeLine = '', tagLine = '', taggerLine = ''] = lines
    const objectHash = objectHashPattern.exec(objectLine)?.groups?.['hash']
    if (Predicate.isNullish(objectHash)) {
      return yield* failPayload('Malformed object header in annotated tag payload')
    }
    const rawType = tagTypePattern.exec(typeLine)?.groups?.['objectType']
    const objectTypeOption = Predicate.isNotNullish(rawType) ? decodeGitTagObjectTypeOption(rawType) : Option.none()
    if (Option.isNone(objectTypeOption)) {
      return yield* failPayload('Malformed type header in annotated tag payload')
    }
    if (!String.startsWith('tag ')(tagLine)) {
      return yield* failPayload('Malformed tag header in annotated tag payload')
    }
    const tagName = String.slice('tag '.length)(tagLine)
    if (!isValidGitTagName(tagName)) {
      return yield* failPayload('Invalid tag name in annotated tag payload')
    }
    const taggerEmail = yield* parseGitIdent(taggerLine, 'tagger')
    return makeGitSignPayload.Tag({
      objectHash,
      objectType: objectTypeOption.value,
      rawBytes,
      tagName,
      taggerEmail,
    })
  })

export const parseGitSignPayload = (rawBytes: Uint8Array): Effect.Effect<GitSignPayload, GitSignPayloadError> =>
  Effect.gen(function* () {
    if (rawBytes.byteLength === zeroLength) {
      return yield* failPayload('Git signing payload must not be empty')
    }
    if (rawBytes.byteLength > maxGitSignPayloadBytes) {
      return yield* failPayload('Git signing payload exceeds maximum allowed size')
    }
    const separatorIndex = rawBytes.findIndex(
      (byte, index) => byte === lfByte && index + oneStep < rawBytes.byteLength && rawBytes[index + oneStep] === lfByte,
    )
    if (separatorIndex <= zeroLength) {
      return yield* failPayload('Git signing payload must contain headers followed by a blank line')
    }
    const headerBytes = rawBytes.subarray(zeroLength, separatorIndex)
    if (headerBytes.some((byte) => byte === nulByte || byte === crByte)) {
      return yield* failPayload('Git signing payload headers must not contain NUL or CR bytes')
    }
    const headerText = yield* Effect.try({
      catch: () => new GitSignPayloadError({ reason: 'Git signing payload headers must be valid UTF-8' }),
      try: () => utf8Decoder.decode(headerBytes),
    })
    const lines = String.split(headerText, '\n')
    const [firstLine] = lines
    if (String.startsWith('tree ')(firstLine)) {
      return yield* parseCommitPayload(lines, rawBytes)
    }
    if (String.startsWith('object ')(firstLine)) {
      return yield* parseTagPayload(lines, rawBytes)
    }
    return yield* failPayload('Payload must be a Git commit or annotated tag signing payload')
  })
