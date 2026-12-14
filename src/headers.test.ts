import { describe, expect, it } from '@effect/vitest'
import { Effect } from 'effect'
import { Headers } from 'effect/http'

import {
  crossOriginDirectFetchHeaderPolicy,
  gatewayNextProxyHeaderPolicy,
  hopByHopSanitizePolicy,
  internalServiceBindingHeaderPolicy,
  sanitizeEffectHeaders,
  sanitizeWebHeaders,
} from './headers.ts'

describe('hop-by-hop and Gateway next() header sanitization', () => {
  it.effect('strips RFC 9110 hop-by-hop headers including Connection-nominated custom headers', () =>
    Effect.sync(() => {
      const incoming = Headers.fromInput({
        accept: 'application/json',
        connection: 'keep-alive, X-Custom-Hop, X-Another-Hop',
        'keep-alive': 'timeout=5',
        'transfer-encoding': 'chunked',
        'x-another-hop': 'drop-me',
        'x-custom-hop': 'drop-me',
        'x-github-api-version': '2022-11-28',
      })

      const sanitized = sanitizeEffectHeaders(incoming, hopByHopSanitizePolicy)

      expect({
        accept: sanitized['accept'],
        connection: sanitized['connection'],
        keepAlive: sanitized['keep-alive'],
        transferEncoding: sanitized['transfer-encoding'],
        xAnotherHop: sanitized['x-another-hop'],
        xCustomHop: sanitized['x-custom-hop'],
        xGithubApiVersion: sanitized['x-github-api-version'],
      }).toStrictEqual({
        accept: 'application/json',
        connection: undefined,
        keepAlive: undefined,
        transferEncoding: undefined,
        xAnotherHop: undefined,
        xCustomHop: undefined,
        xGithubApiVersion: '2022-11-28',
      })
    }),
  )

  it.effect(
    'strips Cloudflare Access, Gateway/Edge, client auth, and hop-by-hop headers on Gateway next() policy',
    () =>
      Effect.sync(() => {
        const incoming = Headers.fromInput({
          accept: 'application/vnd.github+json',
          authorization: 'Bearer spoofed-client-token',
          'cf-access-authenticated-user-email': 'spoofed@example.com',
          'cf-access-custom-header': 'spoofed',
          'cf-access-jwt-assertion': 'fake.jwt.token',
          'cf-connecting-ip': '198.51.100.1',
          'cf-custom-edge-header': 'spoofed-cf-prefix',
          'cf-ray': '123456-NRT',
          'cf-worker': 'attacker.workers.dev',
          'content-type': 'application/json',
          host: 'api.github.com',
          'proxy-authorization': 'Basic spoofed',
          'true-client-ip': '198.51.100.2',
          'user-agent': 'gh-cli',
        })

        const sanitized = sanitizeEffectHeaders(incoming, gatewayNextProxyHeaderPolicy)

        expect({
          accept: sanitized['accept'],
          authorization: sanitized['authorization'],
          cfAccessCustom: sanitized['cf-access-custom-header'],
          cfAccessEmail: sanitized['cf-access-authenticated-user-email'],
          cfAccessJwt: sanitized['cf-access-jwt-assertion'],
          cfConnectingIp: sanitized['cf-connecting-ip'],
          cfCustomEdge: sanitized['cf-custom-edge-header'],
          cfRay: sanitized['cf-ray'],
          cfWorker: sanitized['cf-worker'],
          contentType: sanitized['content-type'],
          host: sanitized['host'],
          proxyAuthorization: sanitized['proxy-authorization'],
          trueClientIp: sanitized['true-client-ip'],
          userAgent: sanitized['user-agent'],
        }).toStrictEqual({
          accept: 'application/vnd.github+json',
          authorization: undefined,
          cfAccessCustom: undefined,
          cfAccessEmail: undefined,
          cfAccessJwt: undefined,
          cfConnectingIp: undefined,
          cfCustomEdge: undefined,
          cfRay: undefined,
          cfWorker: undefined,
          contentType: 'application/json',
          host: 'api.github.com',
          proxyAuthorization: undefined,
          trueClientIp: undefined,
          userAgent: 'gh-cli',
        })
      }),
  )
})

describe('cross-origin and Service Binding header sanitization', () => {
  it.effect('strips Host and Forwarded/X-Forwarded-* headers while preserving business headers', () =>
    Effect.sync(() => {
      const rawWebHeaders = new globalThis.Headers({
        Accept: 'application/json',
        Authorization: 'Bearer spoofed',
        'CF-Access-Client-Id': 'spoofed-id',
        'CF-Access-Jwt-Assertion': 'spoofed-jwt',
        'CF-Connecting-IP': '198.51.100.1',
        Connection: 'keep-alive, X-Hop-Only',
        'Content-Type': 'application/json',
        Forwarded: 'for=198.51.100.1',
        Host: 'fatedb-api.totto2727.dev',
        'X-Forwarded-For': '198.51.100.1',
        'X-Forwarded-Host': 'evil.example',
        'X-Forwarded-Proto': 'http',
        'X-Hop-Only': 'drop',
        'X-Real-IP': '198.51.100.1',
        'X-Request-Id': 'req-123',
      })

      const fatedbSanitized = sanitizeWebHeaders(rawWebHeaders, internalServiceBindingHeaderPolicy)
      const browserSanitized = sanitizeEffectHeaders(
        Headers.fromInput({
          'cf-access-jwt-assertion': 'spoofed-jwt',
          'content-type': 'application/json',
          host: 'browser-api.totto2727.dev',
          'x-forwarded-host': 'evil.example',
        }),
        crossOriginDirectFetchHeaderPolicy,
      )

      const strippedNames = [
        'authorization',
        'cf-access-client-id',
        'cf-access-jwt-assertion',
        'cf-connecting-ip',
        'connection',
        'forwarded',
        'host',
        'x-forwarded-for',
        'x-forwarded-host',
        'x-forwarded-proto',
        'x-hop-only',
        'x-real-ip',
      ]

      expect(strippedNames.map((name) => fatedbSanitized.has(name))).toStrictEqual(strippedNames.map(() => false))
      expect({
        accept: fatedbSanitized.get('accept'),
        contentType: fatedbSanitized.get('content-type'),
        requestId: fatedbSanitized.get('x-request-id'),
      }).toStrictEqual({
        accept: 'application/json',
        contentType: 'application/json',
        requestId: 'req-123',
      })
      expect({
        cfAccessJwt: browserSanitized['cf-access-jwt-assertion'],
        contentType: browserSanitized['content-type'],
        host: browserSanitized['host'],
        xForwardedHost: browserSanitized['x-forwarded-host'],
      }).toStrictEqual({
        cfAccessJwt: undefined,
        contentType: 'application/json',
        host: undefined,
        xForwardedHost: undefined,
      })
    }),
  )
})
