import { describe, expect, it } from '@effect/vitest'
import { Effect, Match } from 'effect'

import { classifyGraphQLDocument, classifyGraphQLPayload } from './graphql.ts'

const textEncoder = new TextEncoder()

const isPureReadQuery = (result: ReturnType<typeof classifyGraphQLDocument>): boolean =>
  Match.value(result).pipe(
    Match.tag('PureReadQuery', () => true),
    Match.tag('RequiresAppToken', () => false),
    Match.exhaustive,
  )

describe('graphql classification', () => {
  it.effect('classifies shorthand and named read queries as pure read queries', () =>
    Effect.sync(() => {
      const shorthand = isPureReadQuery(classifyGraphQLDocument('{ viewer { login } }'))
      const named = isPureReadQuery(
        classifyGraphQLDocument(
          'query GetRepo($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { id } }',
        ),
      )

      expect(shorthand).toBe(true)
      expect(named).toBe(true)
    }),
  )

  it.effect('ignores mutation keywords inside comments and string literals', () =>
    Effect.sync(() => {
      const doc = `
        # mutation should not trigger inside comment
        query Search($q: String = "mutation { deleteRepo }") {
          search(query: """mutation { createIssue }""", type: ISSUE, first: 5) {
            issueCount
          }
        }
      `
      const result = isPureReadQuery(classifyGraphQLDocument(doc))

      expect(result).toBe(true)
    }),
  )

  it.effect('supports fragment definitions alongside a single read query', () =>
    Effect.sync(() => {
      const doc = `
        fragment RepoFields on Repository { nameWithOwner }
        query ReadRepo { viewer { repositories(first: 1) { nodes { ...RepoFields } } } }
      `
      const result = isPureReadQuery(classifyGraphQLDocument(doc))

      expect(result).toBe(true)
    }),
  )

  it.effect('respects operationName for multi-operation documents', () =>
    Effect.sync(() => {
      const doc = `
        query ReadViewer { viewer { login } }
        mutation CreateComment($id: ID!) { addComment(input: { subjectId: $id, body: "hi" }) { clientMutationId } }
      `

      expect(isPureReadQuery(classifyGraphQLDocument(doc, 'ReadViewer'))).toBe(true)
      expect(isPureReadQuery(classifyGraphQLDocument(doc, 'CreateComment'))).toBe(false)
      expect(isPureReadQuery(classifyGraphQLDocument(doc))).toBe(false)
      expect(isPureReadQuery(classifyGraphQLDocument(doc, 'MissingOp'))).toBe(false)
    }),
  )

  it.effect('routes mutations, subscriptions, and malformed payloads to GitHub App token', () =>
    Effect.gen(function* () {
      const invalidJson = yield* classifyGraphQLPayload(textEncoder.encode('{broken'))
      const validQuery = yield* classifyGraphQLPayload(
        textEncoder.encode(JSON.stringify({ query: '{ viewer { login } }' })),
      )

      expect(
        isPureReadQuery(classifyGraphQLDocument('mutation { createIssue(input: { repositoryId: "1" }) { id } }')),
      ).toBe(false)
      expect(isPureReadQuery(classifyGraphQLDocument('subscription { onUpdate { id } }'))).toBe(false)
      expect(isPureReadQuery(classifyGraphQLDocument(''))).toBe(false)
      expect(isPureReadQuery(invalidJson)).toBe(false)
      expect(isPureReadQuery(validQuery)).toBe(true)
    }),
  )
})
