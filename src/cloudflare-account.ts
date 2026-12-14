import { Context } from 'effect'
import type { Effect } from 'effect'

import { decodeNonEmptyString } from './config.ts'
import type { DomainProxyError } from './proxy.ts'

export interface CloudflareAccountIdShape {
  accountId: Effect.Effect<string, DomainProxyError>
}

export class CloudflareAccountId extends Context.Service<CloudflareAccountId, CloudflareAccountIdShape>()(
  'auth-proxy/CloudflareAccountId',
) {}

export const makeCloudflareAccountId = (rawAccountId: string | undefined, label: string): CloudflareAccountIdShape => ({
  accountId: decodeNonEmptyString(rawAccountId, label),
})
