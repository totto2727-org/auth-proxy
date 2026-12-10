import { Context, Layer } from 'effect'

export interface AuthProxyPolicyShape {
  githubAllowedOwners: string[]
  githubApiBaseUrl: string
  tursoOrganizations: string[]
  tursoApiBaseUrl: string
}

export class AuthProxyPolicy extends Context.Service<AuthProxyPolicy, AuthProxyPolicyShape>()(
  'auth-proxy/AuthProxyPolicy',
) {}

export const defaultAuthProxyPolicy: AuthProxyPolicyShape = {
  githubAllowedOwners: ['totto2727', 'totto2727-*'],
  githubApiBaseUrl: 'https://api.github.com',
  tursoApiBaseUrl: 'https://api.turso.tech',
  tursoOrganizations: ['totto2727', 'totto2727-ai', 'totto2727-org'],
}

export const AuthProxyPolicyLive: Layer.Layer<AuthProxyPolicy> = Layer.succeed(AuthProxyPolicy, defaultAuthProxyPolicy)
