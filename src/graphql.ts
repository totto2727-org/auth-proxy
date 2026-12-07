import { Array, Data, Effect, Match, Option, Predicate, Schema, String } from 'effect'

export type GraphQLClassification = Data.TaggedEnum<{
  PureReadQuery: { kind: 'query' }
  RequiresAppToken: { reason: string }
}>

export const makeGraphQLClassification = Data.taggedEnum<GraphQLClassification>()

const VariablesRecord = Schema.Record(Schema.String, Schema.Unknown)
const GraphQLRequestBody = Schema.Struct({
  operationName: Schema.optional(Schema.NullOr(Schema.String)),
  query: Schema.String,
  variables: Schema.optional(Schema.NullOr(VariablesRecord)),
})

const decodeGraphQLJson = Schema.decodeEffect(Schema.fromJsonString(GraphQLRequestBody))

export type GraphQLTargetHint = Data.TaggedEnum<{
  Owner: { owner: string }
  NodeId: { nodeId: string }
  Unknown: { reason: string }
}>

export const makeGraphQLTargetHint = Data.taggedEnum<GraphQLTargetHint>()

type TopLevelToken = Data.TaggedEnum<{
  Word: { value: string }
  LBrace: { symbol: '{' }
  RBrace: { symbol: '}' }
}>

const makeTopLevelToken = Data.taggedEnum<TopLevelToken>()

interface ScanState {
  index: number
  tokens: Array<TopLevelToken>
  braceDepth: number
  parenDepth: number
}

const asciiUpperA = 65
const asciiUpperZ = 90
const asciiLowerA = 97
const asciiLowerZ = 122
const asciiZero = 48
const asciiNine = 57
const asciiUnderscore = 95
const stepOne = 1
const stepTwo = 2
const blockDelimiterLength = 3
const escapedBlockDelimiterLength = 4
const notFoundIndex = -1
const zeroDepth = 0
const singleOperationCount = 1
const blockQuoteDelimiter = '"""'
const escapedBlockQuoteDelimiter = `\\${blockQuoteDelimiter}`

const isWordStart = (code: number): boolean =>
  (code >= asciiUpperA && code <= asciiUpperZ) ||
  (code >= asciiLowerA && code <= asciiLowerZ) ||
  code === asciiUnderscore

const isWordPart = (code: number): boolean => isWordStart(code) || (code >= asciiZero && code <= asciiNine)

const skipComment = (source: string, start: number): number => {
  const newlineIndex = source.indexOf('\n', start)
  return newlineIndex === notFoundIndex ? source.length : newlineIndex + stepOne
}

const skipBlockString = (source: string, start: number): number => {
  const step = (cursor: number): number => {
    if (cursor >= source.length) {
      return source.length
    }
    if (source.startsWith(escapedBlockQuoteDelimiter, cursor)) {
      return step(cursor + escapedBlockDelimiterLength)
    }
    if (source.startsWith(blockQuoteDelimiter, cursor)) {
      return cursor + blockDelimiterLength
    }
    return step(cursor + stepOne)
  }
  return step(start + blockDelimiterLength)
}

const skipQuotedString = (source: string, start: number): number => {
  const step = (cursor: number): number => {
    if (cursor >= source.length) {
      return source.length
    }
    const ch = source.charAt(cursor)
    if (ch === '\\') {
      return step(cursor + stepTwo)
    }
    if (ch === '"' || ch === '\n' || ch === '\r') {
      return cursor + stepOne
    }
    return step(cursor + stepOne)
  }
  return step(start + stepOne)
}

const readWordEnd = (source: string, start: number): number => {
  const step = (cursor: number): number => {
    if (cursor >= source.length) {
      return cursor
    }
    const code = source.codePointAt(cursor)
    return Predicate.isNotNullish(code) && isWordPart(code) ? step(cursor + stepOne) : cursor
  }
  return step(start + stepOne)
}

const isWhitespaceOrComma = (ch: string): boolean =>
  ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === ','

const advanceBraceOrParen = (ch: string, state: ScanState): Option.Option<ScanState> => {
  if (ch === '{') {
    const tokens =
      state.braceDepth === zeroDepth && state.parenDepth === zeroDepth
        ? Array.append(state.tokens, makeTopLevelToken.LBrace({ symbol: '{' }))
        : state.tokens
    return Option.some({ ...state, braceDepth: state.braceDepth + stepOne, index: state.index + stepOne, tokens })
  }
  if (ch === '}') {
    const nextDepth = Math.max(zeroDepth, state.braceDepth - stepOne)
    const tokens =
      nextDepth === zeroDepth && state.parenDepth === zeroDepth
        ? Array.append(state.tokens, makeTopLevelToken.RBrace({ symbol: '}' }))
        : state.tokens
    return Option.some({ ...state, braceDepth: nextDepth, index: state.index + stepOne, tokens })
  }
  if (ch === '(') {
    return Option.some({ ...state, index: state.index + stepOne, parenDepth: state.parenDepth + stepOne })
  }
  if (ch === ')') {
    return Option.some({
      ...state,
      index: state.index + stepOne,
      parenDepth: Math.max(zeroDepth, state.parenDepth - stepOne),
    })
  }
  return Option.none()
}

const advanceScanState = (source: string, state: ScanState): ScanState => {
  const ch = source.charAt(state.index)
  if (isWhitespaceOrComma(ch)) {
    return { ...state, index: state.index + stepOne }
  }
  if (ch === '#') {
    return { ...state, index: skipComment(source, state.index) }
  }
  if (source.startsWith(blockQuoteDelimiter, state.index)) {
    return { ...state, index: skipBlockString(source, state.index) }
  }
  if (ch === '"') {
    return { ...state, index: skipQuotedString(source, state.index) }
  }
  const delimiterState = advanceBraceOrParen(ch, state)
  if (Option.isSome(delimiterState)) {
    return delimiterState.value
  }
  const code = source.codePointAt(state.index)
  if (Predicate.isNotNullish(code) && isWordStart(code)) {
    const end = readWordEnd(source, state.index)
    const value = String.slice(state.index, end)(source)
    const tokens =
      state.braceDepth === zeroDepth && state.parenDepth === zeroDepth
        ? Array.append(state.tokens, makeTopLevelToken.Word({ value }))
        : state.tokens
    return { ...state, index: end, tokens }
  }
  return { ...state, index: state.index + stepOne }
}

const tokenizeTopLevel = (source: string): Array<TopLevelToken> => {
  const step = (state: ScanState): Array<TopLevelToken> =>
    state.index >= source.length ? state.tokens : step(advanceScanState(source, state))
  return step({ braceDepth: zeroDepth, index: zeroDepth, parenDepth: zeroDepth, tokens: [] })
}

interface ParsedOperation {
  kind: 'query' | 'mutation' | 'subscription'
  name: Option.Option<string>
}

const isLBrace = (token: TopLevelToken): boolean =>
  Match.value(token).pipe(
    Match.tag('LBrace', () => true),
    Match.orElse(() => false),
  )

const isRBrace = (token: TopLevelToken): boolean =>
  Match.value(token).pipe(
    Match.tag('RBrace', () => true),
    Match.orElse(() => false),
  )

const tokenWord = (token: TopLevelToken): Option.Option<string> =>
  Match.value(token).pipe(
    Match.tag('Word', ({ value }) => Option.some(value)),
    Match.orElse(() => Option.none()),
  )

const findClosingBraceAfter = (tokens: Array<TopLevelToken>, startIndex: number): Option.Option<number> => {
  const braceOffset = Array.findFirstIndex(Array.drop(tokens, startIndex), (token) => isLBrace(token))
  if (Option.isNone(braceOffset)) {
    return Option.none()
  }
  const closeIdx = startIndex + braceOffset.value + stepOne
  const closing = Array.get(tokens, closeIdx)
  return Option.isSome(closing) && isRBrace(closing.value) ? Option.some(closeIdx) : Option.none()
}

const parseTopLevelOperations = (tokens: Array<TopLevelToken>): Option.Option<Array<ParsedOperation>> => {
  const step = (index: number, operations: Array<ParsedOperation>): Option.Option<Array<ParsedOperation>> => {
    const token = Array.get(tokens, index)
    if (Option.isNone(token)) {
      return Option.some(operations)
    }
    return Match.value(token.value).pipe(
      Match.tagsExhaustive({
        LBrace: () => {
          const closing = Array.get(tokens, index + stepOne)
          if (Option.isNone(closing) || !isRBrace(closing.value)) {
            return Option.none()
          }
          return step(index + stepTwo, Array.append(operations, { kind: 'query', name: Option.none() }))
        },
        RBrace: () => Option.none(),
        Word: ({ value }) => {
          if (value === 'fragment') {
            const closeIdx = findClosingBraceAfter(tokens, index + stepOne)
            return Option.isNone(closeIdx) ? Option.none() : step(closeIdx.value + stepOne, operations)
          }
          if (value === 'query' || value === 'mutation' || value === 'subscription') {
            const nextToken = Array.get(tokens, index + stepOne)
            const name = Option.flatMap(nextToken, (candidate) => tokenWord(candidate))
            const closeIdx = findClosingBraceAfter(tokens, index + stepOne)
            if (Option.isNone(closeIdx)) {
              return Option.none()
            }
            return step(closeIdx.value + stepOne, Array.append(operations, { kind: value, name }))
          }
          return Option.none()
        },
      }),
    )
  }

  return step(zeroDepth, [])
}

const classifySelectedOperation = (
  operations: Array<ParsedOperation>,
  operationName: string,
): GraphQLClassification => {
  const selected = Array.filter(operations, (op) => Option.isSome(op.name) && op.name.value === operationName)
  if (selected.length !== singleOperationCount) {
    return makeGraphQLClassification.RequiresAppToken({
      reason: `Ambiguous or missing GraphQL operationName: ${operationName}`,
    })
  }
  const [target] = selected
  if (Predicate.isNullish(target) || target.kind !== 'query') {
    return makeGraphQLClassification.RequiresAppToken({
      reason: `GraphQL operation ${operationName} is not a pure query`,
    })
  }
  return makeGraphQLClassification.PureReadQuery({ kind: 'query' })
}

export const classifyGraphQLDocument = (query: string, operationName?: string | null): GraphQLClassification => {
  const trimmed = String.trim(query)
  if (String.isEmpty(trimmed)) {
    return makeGraphQLClassification.RequiresAppToken({ reason: 'Empty GraphQL document' })
  }
  const parsed = parseTopLevelOperations(tokenizeTopLevel(trimmed))
  if (Option.isNone(parsed)) {
    return makeGraphQLClassification.RequiresAppToken({ reason: 'Undecidable GraphQL document syntax' })
  }
  const operations = parsed.value
  if (Array.isReadonlyArrayEmpty(operations)) {
    return makeGraphQLClassification.RequiresAppToken({ reason: 'GraphQL document contains no operations' })
  }
  if (Predicate.isNotNullish(operationName) && !String.isEmpty(String.trim(operationName))) {
    return classifySelectedOperation(operations, operationName)
  }
  const allQueries = Array.every(operations, (op) => op.kind === 'query')
  if (!allQueries) {
    return makeGraphQLClassification.RequiresAppToken({ reason: 'GraphQL document contains mutation or subscription' })
  }
  if (operations.length > singleOperationCount) {
    return makeGraphQLClassification.RequiresAppToken({ reason: 'Multiple GraphQL operations without operationName' })
  }
  return makeGraphQLClassification.PureReadQuery({ kind: 'query' })
}

const textDecoder = new TextDecoder()

const ownerVariableKeys: string[] = ['owner', 'repositoryOwner', 'organization', 'org', 'login']
const nameWithOwnerKeys: string[] = ['nameWithOwner', 'repositoryNameWithOwner', 'repo']
const nodeIdVariableKeys: string[] = [
  'repositoryId',
  'subjectId',
  'issueId',
  'pullRequestId',
  'projectId',
  'discussionId',
  'ownerId',
  'id',
]

const readNonEmptyString = (record: Record<string, unknown>, key: string): Option.Option<string> => {
  const value = record[key]
  if (!Predicate.isString(value)) {
    return Option.none()
  }
  const trimmed = String.trim(value)
  return String.isEmpty(trimmed) ? Option.none() : Option.some(trimmed)
}

const findFirstMatchingValue = (record: Record<string, unknown>, keys: string[]): Option.Option<string> => {
  const matchedKey = Array.findFirst(keys, (key) => Option.isSome(readNonEmptyString(record, key)))
  return Option.flatMap(matchedKey, (key) => readNonEmptyString(record, key))
}

const extractHintFromRecord = (record: Record<string, unknown>): Option.Option<GraphQLTargetHint> => {
  const owner = findFirstMatchingValue(record, ownerVariableKeys)
  if (Option.isSome(owner)) {
    return Option.some(makeGraphQLTargetHint.Owner({ owner: owner.value }))
  }
  const fullRepo = findFirstMatchingValue(record, nameWithOwnerKeys)
  if (Option.isSome(fullRepo) && String.includes('/')(fullRepo.value)) {
    const [repoOwner] = String.split('/')(fullRepo.value)
    if (Predicate.isNotNullish(repoOwner) && !String.isEmpty(repoOwner)) {
      return Option.some(makeGraphQLTargetHint.Owner({ owner: repoOwner }))
    }
  }
  const nodeId = findFirstMatchingValue(record, nodeIdVariableKeys)
  if (Option.isSome(nodeId)) {
    return Option.some(makeGraphQLTargetHint.NodeId({ nodeId: nodeId.value }))
  }
  return Option.none()
}

export const extractGraphQLTargetHint = (bodyBytes: Uint8Array): Effect.Effect<GraphQLTargetHint> =>
  decodeGraphQLJson(textDecoder.decode(bodyBytes)).pipe(
    Effect.map((decoded) => {
      const { variables } = decoded
      if (Predicate.isNullish(variables)) {
        return makeGraphQLTargetHint.Unknown({ reason: 'No GraphQL variables provided' })
      }
      const fromRoot = extractHintFromRecord(variables)
      if (Option.isSome(fromRoot)) {
        return fromRoot.value
      }
      const { input } = variables
      if (Predicate.isObject(input)) {
        const fromInput = extractHintFromRecord(input)
        if (Option.isSome(fromInput)) {
          return fromInput.value
        }
      }
      return makeGraphQLTargetHint.Unknown({ reason: 'Could not extract owner or node ID from GraphQL variables' })
    }),
    Effect.orElseSucceed(() => makeGraphQLTargetHint.Unknown({ reason: 'Invalid GraphQL JSON payload' })),
  )

export const classifyGraphQLPayload = (bodyBytes: Uint8Array): Effect.Effect<GraphQLClassification> =>
  decodeGraphQLJson(textDecoder.decode(bodyBytes)).pipe(
    Effect.map((decoded) => classifyGraphQLDocument(decoded.query, decoded.operationName)),
    Effect.orElseSucceed(() => makeGraphQLClassification.RequiresAppToken({ reason: 'Invalid GraphQL JSON payload' })),
  )
