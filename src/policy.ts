import { Context, Layer } from 'effect'

export interface AuthProxyPolicyShape {
  githubAllowedOwners: string[]
  githubApiBaseUrl: string
  githubWebHost: string
  githubApiHost: string
  githubUploadsHost: string
  tursoOrganizations: string[]
  tursoApiBaseUrl: string
  tursoApiHost: string
  tursoDataPlaneHostPattern: string
  cloudflareApiHosts: string[]
  context7Hosts: string[]
  monidHosts: string[]
  projektorHosts: string[]
}

export class AuthProxyPolicy extends Context.Service<AuthProxyPolicy, AuthProxyPolicyShape>()(
  'auth-proxy/AuthProxyPolicy',
) {}

export const defaultAuthProxyPolicy: AuthProxyPolicyShape = {
  cloudflareApiHosts: ['api.cloudflare.com'],
  context7Hosts: ['context7.com', 'mcp.context7.com'],
  githubAllowedOwners: ['totto2727', 'totto2727-*'],
  githubApiBaseUrl: 'https://api.github.com',
  githubApiHost: 'api.github.com',
  githubUploadsHost: 'uploads.github.com',
  githubWebHost: 'github.com',
  monidHosts: ['api.monid.ai'],
  projektorHosts: ['projektor-api.totto2727.dev'],
  tursoApiBaseUrl: 'https://api.turso.tech',
  tursoApiHost: 'api.turso.tech',
  tursoDataPlaneHostPattern: '*.turso.io',
  tursoOrganizations: ['totto2727', 'totto2727-ai', 'totto2727-org'],
}

export const AuthProxyPolicyLive: Layer.Layer<AuthProxyPolicy> = Layer.succeed(AuthProxyPolicy, defaultAuthProxyPolicy)
