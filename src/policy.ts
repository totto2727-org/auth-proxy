import { Context, Layer } from 'effect'

export interface AuthProxyPolicyShape {
  githubAllowedOwners: string[]
  githubApiBaseUrl: string
}

export class AuthProxyPolicy extends Context.Service<AuthProxyPolicy, AuthProxyPolicyShape>()(
  'auth-proxy/AuthProxyPolicy',
) {}

export const defaultAuthProxyPolicy: AuthProxyPolicyShape = {
  githubAllowedOwners: ['totto2727', 'totto2727-*'],
  githubApiBaseUrl: 'https://api.github.com',
}

export const AuthProxyPolicyLive: Layer.Layer<AuthProxyPolicy> = Layer.succeed(AuthProxyPolicy, defaultAuthProxyPolicy)
