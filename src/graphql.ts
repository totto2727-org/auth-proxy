import { Array, Data, Effect, Option, Predicate, Result, Schema, String } from 'effect'
import { Kind, parse } from 'graphql/language'
import type {
  DocumentNode,
  FragmentDefinitionNode,
  OperationDefinitionNode,
  SelectionNode,
  SelectionSetNode,
  ValueNode,
} from 'graphql/language'

export type GraphQLClassification = Data.TaggedEnum<{
  PureReadQuery: { kind: 'query' }
  RequiresAppToken: { reason: string }
}>

export const makeGraphQLClassification = Data.taggedEnum<GraphQLClassification>()

export interface GraphQLTargetHints {
  owners: string[]
  nodeIds: string[]
}

const emptyHints: GraphQLTargetHints = {
  nodeIds: [],
  owners: [],
}

const singleOperationCount = 1
const textDecoder = new TextDecoder()

const VariablesRecord = Schema.Record(Schema.String, Schema.Unknown)
const GraphQLRequestBody = Schema.Struct({
  operationName: Schema.optional(Schema.NullOr(Schema.String)),
  query: Schema.String,
  variables: Schema.optional(Schema.NullOr(VariablesRecord)),
})

const decodeGraphQLJson = Schema.decodeEffect(Schema.fromJsonString(GraphQLRequestBody))

const ownerKeySet: ReadonlySet<string> = new Set(['owner', 'repositoryOwner', 'organization', 'org', 'login'])
const nameWithOwnerKeySet: ReadonlySet<string> = new Set(['nameWithOwner', 'repositoryNameWithOwner', 'repo'])
const nodeIdKeySet: ReadonlySet<string> = new Set([
  'repositoryId',
  'subjectId',
  'issueId',
  'pullRequestId',
  'projectId',
  'discussionId',
  'ownerId',
  'id',
])

const parseGraphQLDocument = (query: string): Option.Option<DocumentNode> => {
  const trimmed = String.trim(query)
  if (String.isEmpty(trimmed)) {
    return Option.none()
  }
  const parsed = Result.try(() => parse(trimmed, { noLocation: true }))
  return Result.isSuccess(parsed) ? Option.some(parsed.success) : Option.none()
}

const extractOperationDefinition = (
  definition: DocumentNode['definitions'][number],
): Result.Result<OperationDefinitionNode, void> =>
  definition.kind === Kind.OPERATION_DEFINITION ? Result.succeed(definition) : Result.failVoid

const extractFragmentEntry = (
  definition: DocumentNode['definitions'][number],
): Result.Result<[string, FragmentDefinitionNode], void> =>
  definition.kind === Kind.FRAGMENT_DEFINITION ? Result.succeed([definition.name.value, definition]) : Result.failVoid

const selectOperation = (
  document: DocumentNode,
  operationName?: string | null,
): Result.Result<OperationDefinitionNode, string> => {
  const operations = Array.filterMap(document.definitions, extractOperationDefinition)
  if (Array.isReadonlyArrayEmpty(operations)) {
    return Result.fail('GraphQL document contains no operations')
  }
  if (Predicate.isNotNullish(operationName) && !String.isEmpty(String.trim(operationName))) {
    const matched = Array.filter(operations, (op) => op.name?.value === operationName)
    const [selected] = matched
    if (matched.length !== singleOperationCount || Predicate.isNullish(selected)) {
      return Result.fail(`Ambiguous or missing GraphQL operationName: ${operationName}`)
    }
    return Result.succeed(selected)
  }
  if (operations.length > singleOperationCount) {
    return Result.fail('Multiple GraphQL operations without operationName')
  }
  const [single] = operations
  return Predicate.isNotNullish(single)
    ? Result.succeed(single)
    : Result.fail('GraphQL document contains no operations')
}

export const classifyGraphQLDocument = (query: string, operationName?: string | null): GraphQLClassification => {
  const document = parseGraphQLDocument(query)
  if (Option.isNone(document)) {
    return makeGraphQLClassification.RequiresAppToken({ reason: 'Empty or invalid GraphQL document syntax' })
  }
  const selected = selectOperation(document.value, operationName)
  if (Result.isFailure(selected)) {
    return makeGraphQLClassification.RequiresAppToken({ reason: selected.failure })
  }
  if (selected.success.operation !== 'query') {
    return makeGraphQLClassification.RequiresAppToken({
      reason: `GraphQL operation ${selected.success.operation} requires GitHub App token`,
    })
  }
  return makeGraphQLClassification.PureReadQuery({ kind: 'query' })
}

interface HintContext {
  fragments: ReadonlyMap<string, FragmentDefinitionNode>
  variables: Record<string, unknown> | null | undefined
  visitedFragments: Set<string>
  owners: Set<string>
  nodeIds: Set<string>
}

const collectStringHintForKey = (key: string, rawValue: string, ctx: HintContext): void => {
  const trimmed = String.trim(rawValue)
  if (String.isEmpty(trimmed)) {
    return
  }
  if (ownerKeySet.has(key)) {
    ctx.owners.add(String.toLowerCase(trimmed))
    return
  }
  if (nameWithOwnerKeySet.has(key) && String.includes('/')(trimmed)) {
    const [repoOwner] = String.split('/')(trimmed)
    if (Predicate.isNotNullish(repoOwner) && !String.isEmpty(String.trim(repoOwner))) {
      ctx.owners.add(String.toLowerCase(String.trim(repoOwner)))
    }
    return
  }
  if (nodeIdKeySet.has(key)) {
    ctx.nodeIds.add(trimmed)
  }
}

const collectFromUnknownValue = (key: string, value: unknown, ctx: HintContext): void => {
  if (Predicate.isString(value)) {
    collectStringHintForKey(key, value, ctx)
    return
  }
  if (Array.isArray(value)) {
    Array.forEach(value, (item) => {
      collectFromUnknownValue(key, item, ctx)
    })
    return
  }
  if (Predicate.isObject(value)) {
    Array.forEach(Object.entries(value), ([nestedKey, nestedValue]) => {
      collectFromUnknownValue(nestedKey, nestedValue, ctx)
    })
  }
}

const collectFromAstValue = (key: string, node: ValueNode, ctx: HintContext): void => {
  if (node.kind === Kind.STRING) {
    collectStringHintForKey(key, node.value, ctx)
    return
  }
  if (node.kind === Kind.VARIABLE) {
    if (Predicate.isNotNullish(ctx.variables) && Object.hasOwn(ctx.variables, node.name.value)) {
      collectFromUnknownValue(key, ctx.variables[node.name.value], ctx)
    }
    return
  }
  if (node.kind === Kind.OBJECT) {
    Array.forEach(node.fields, (field) => {
      collectFromAstValue(field.name.value, field.value, ctx)
    })
    return
  }
  if (node.kind === Kind.LIST) {
    Array.forEach(node.values, (item) => {
      collectFromAstValue(key, item, ctx)
    })
  }
}

const collectFromSelectionSet = (selectionSet: SelectionSetNode, ctx: HintContext): void => {
  Array.forEach(selectionSet.selections, (selection: SelectionNode) => {
    if (selection.kind === Kind.FIELD) {
      if (Predicate.isNotNullish(selection.arguments)) {
        Array.forEach(selection.arguments, (arg) => {
          collectFromAstValue(arg.name.value, arg.value, ctx)
        })
      }
      if (Predicate.isNotNullish(selection.selectionSet)) {
        collectFromSelectionSet(selection.selectionSet, ctx)
      }
      return
    }
    if (selection.kind === Kind.INLINE_FRAGMENT) {
      collectFromSelectionSet(selection.selectionSet, ctx)
      return
    }
    const fragmentName = selection.name.value
    if (!ctx.visitedFragments.has(fragmentName)) {
      ctx.visitedFragments.add(fragmentName)
      const fragment = ctx.fragments.get(fragmentName)
      if (Predicate.isNotNullish(fragment)) {
        collectFromSelectionSet(fragment.selectionSet, ctx)
      }
    }
  })
}

export const extractGraphQLTargetHints = (bodyBytes: Uint8Array): Effect.Effect<GraphQLTargetHints> =>
  decodeGraphQLJson(textDecoder.decode(bodyBytes)).pipe(
    Effect.map((decoded) => {
      const document = parseGraphQLDocument(decoded.query)
      if (Option.isNone(document)) {
        return emptyHints
      }
      const selected = selectOperation(document.value, decoded.operationName)
      if (Result.isFailure(selected)) {
        return emptyHints
      }
      const fragmentEntries = Array.filterMap(document.value.definitions, extractFragmentEntry)
      const ctx: HintContext = {
        fragments: new Map<string, FragmentDefinitionNode>(fragmentEntries),
        nodeIds: new Set<string>(),
        owners: new Set<string>(),
        variables: decoded.variables,
        visitedFragments: new Set<string>(),
      }
      collectFromSelectionSet(selected.success.selectionSet, ctx)
      return {
        nodeIds: [...ctx.nodeIds],
        owners: [...ctx.owners],
      }
    }),
    Effect.orElseSucceed(() => emptyHints),
  )

export const classifyGraphQLPayload = (bodyBytes: Uint8Array): Effect.Effect<GraphQLClassification> =>
  decodeGraphQLJson(textDecoder.decode(bodyBytes)).pipe(
    Effect.map((decoded) => classifyGraphQLDocument(decoded.query, decoded.operationName)),
    Effect.orElseSucceed(() => makeGraphQLClassification.RequiresAppToken({ reason: 'Invalid GraphQL JSON payload' })),
  )
