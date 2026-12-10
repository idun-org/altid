import { beforeAll, describe, expect, test } from 'bun:test'
import { X509Certificate } from 'node:crypto'
import { CompactEncrypt, SignJWT, base64url, generateKeyPair, importJWK, importPKCS8, jwtVerify } from 'jose'
import type { MdocVerificationBackend, ReplayGuard, VerifiedMdoc } from '@idun/eudi-verifier'
import {
  ALTID_DANISH_NAMESPACE, ALTID_PID_DOCTYPE, completeAltIdLogin,
  createAltIdIdentityQuery, createAltIdLoginRequest, receiveAltIdLoginResponse
} from '../src/index.js'
import type { AltIdLoginSession, AltIdLoginStore, PendingAltIdLogin } from '../src/index.js'

const now = Date.UTC(2026, 11, 7, 12)
const clock = () => now
let certificate: string
let rootCertificate: string
let signingKey: CryptoKey
let registrationToken: string
let clientId: string

beforeAll(async () => {
  certificate = await Bun.file(new URL('./fixtures/test-verifier.pem', import.meta.url)).text()
  rootCertificate = await Bun.file(new URL('./fixtures/test-root.pem', import.meta.url)).text()
  signingKey = await importPKCS8(await Bun.file(new URL('./fixtures/test-verifier-key.pem', import.meta.url)).text(), 'RS256')
  const cert = new X509Certificate(certificate)
  clientId = `x509_hash:${base64url.encode(new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(cert.raw))))}`
  // Synthetic configuration token. The wallet verifies real RPR tokens in production.
  registrationToken = await new SignJWT({}).setSubject(clientId)
    .setExpirationTime(Math.floor(now / 1000) + 3600).setProtectedHeader({ alg: 'RS256' }).sign(signingKey)
})

function options() {
  return {
    environment: 'test' as const, certificateChainPem: [certificate], signingKey, registrationToken,
    claims: [{ attribute: 'full_name' as const, retain: false }],
    requestUri: 'https://idun.example/requests/example', responseUri: 'https://idun.example/response',
    redirectUri: 'https://idun.example/complete', browserSessionId: 'original-browser-session',
    browser: 'safari' as const, clock
  }
}

function stores() {
  const consumed = new Set<string>()
  const pending = new Map<string, PendingAltIdLogin>()
  const replayGuard: ReplayGuard = { async consume(id) {
    if (consumed.has(id)) return false
    consumed.add(id)
    return true
  } }
  const loginStore: AltIdLoginStore = {
    async savePending(login) { pending.set(login.responseCode, login) },
    async takePending(code) {
      const login = pending.get(code)
      pending.delete(code)
      return login
    }
  }
  return { replayGuard, loginStore }
}

const identity: VerifiedMdoc = {
  docType: ALTID_PID_DOCTYPE,
  claims: [{ namespace: ALTID_DANISH_NAMESPACE, element: 'full_name', value: 'Example Person' }]
}

/** Protocol test backend only. No credential signature/trust validation is simulated. */
const backend: MdocVerificationBackend = { async verify() { return identity } }

async function walletResponse(session: AltIdLoginSession) {
  const key = await importJWK(session.presentation.publicEncryptionJwk, 'ECDH-ES')
  return new CompactEncrypt(new TextEncoder().encode(JSON.stringify({
    state: session.presentation.state, vp_token: { identity: ['AQID'] }
  }))).setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM', kid: session.presentation.id }).encrypt(key)
}

async function pendingLogin() {
  const { session } = await createAltIdLoginRequest(options())
  const storage = stores()
  const reply = await receiveAltIdLoginResponse({
    session, response: await walletResponse(session), backend, ...storage, clock
  })
  const responseCode = new URL(reply.redirect_uri).searchParams.get('response_code')!
  return { session, reply, responseCode, ...storage }
}

describe('AltID identity requests', () => {
  test('signs the Danish profile with the leaf certificate and correct registration', async () => {
    const request = await createAltIdLoginRequest(options())
    const { payload, protectedHeader } = await jwtVerify(request.requestObjectJwt, new X509Certificate(certificate).publicKey, {
      issuer: clientId, audience: 'https://self-issued.me/v2', algorithms: ['RS256'], currentDate: new Date(now)
    })
    expect(protectedHeader.typ).toBe('oauth-authz-req+jwt')
    expect(protectedHeader.x5c).toHaveLength(1)
    expect(payload.response_mode).toBe('direct_post.jwt')
    expect(payload.client_id).toBe(clientId)
    expect(payload.dcql_query).toEqual(createAltIdIdentityQuery(options().claims))
    expect(payload.verifier_info).toEqual([{ format: 'dktb-rpr+jwt', data: registrationToken }])
    expect(payload.client_metadata).toMatchObject({
      encrypted_response_enc_values_supported: ['A128GCM', 'A256GCM'],
      jwks: { keys: [{ crv: 'P-256', kty: 'EC', use: 'enc', alg: 'ECDH-ES', kid: request.session.presentation.id }] },
      vp_formats_supported: { mso_mdoc: { issuerauth_alg_values: [-7], deviceauth_alg_values: [-7] } }
    })
    expect(JSON.stringify(payload)).not.toContain('original-browser-session')
    expect(JSON.stringify(payload)).not.toContain('personal_administrative_number')
    const wallet = new URL(request.walletUrl)
    expect(wallet.origin).toBe('https://app.test.tegnebog.dk')
    expect(wallet.searchParams.get('client_id')).toBe(clientId)
    expect(wallet.searchParams.get('request_uri')).toBe(options().requestUri)
    expect([...wallet.searchParams.keys()].sort()).toEqual(['client_id', 'request_uri'])
  })

  test('selects the production wallet only with explicit environment configuration', async () => {
    const request = await createAltIdLoginRequest({ ...options(), environment: 'production' })
    expect(new URL(request.walletUrl).origin).toBe('https://app.tegnebog.dk')
  })

  test('uses the Danish namespace only for full_name and has no default identity claims', () => {
    const query = createAltIdIdentityQuery([
      { attribute: 'full_name', retain: false }, { attribute: 'birth_date', retain: true }
    ])
    expect(query.credentials[0].claims.map((claim) => claim.path)).toEqual([
      [ALTID_DANISH_NAMESPACE, 'full_name'], [ALTID_PID_DOCTYPE, 'birth_date']
    ])
    expect(() => createAltIdIdentityQuery([])).toThrow()
  })

  test('rejects a root in the request signing chain', async () => {
    await expect(createAltIdLoginRequest({ ...options(), certificateChainPem: [certificate, rootCertificate] }))
      .rejects.toMatchObject({ code: 'invalid_configuration' })
  })

  test('rejects a private key that does not match the certificate', async () => {
    const other = await generateKeyPair('RS256')
    await expect(createAltIdLoginRequest({ ...options(), signingKey: other.privateKey }))
      .rejects.toMatchObject({ code: 'invalid_configuration' })
  })

  test('rejects a registration bound to another certificate', async () => {
    const token = await new SignJWT({}).setSubject('another-certificate')
      .setExpirationTime(Math.floor(now / 1000) + 3600).setProtectedHeader({ alg: 'RS256' }).sign(signingKey)
    await expect(createAltIdLoginRequest({ ...options(), registrationToken: token }))
      .rejects.toMatchObject({ code: 'invalid_configuration' })
  })

  test('rejects credentials that will expire before the request', async () => {
    const token = await new SignJWT({}).setSubject(clientId)
      .setExpirationTime(Math.floor(now / 1000) + 30).setProtectedHeader({ alg: 'RS256' }).sign(signingKey)
    await expect(createAltIdLoginRequest({ ...options(), registrationToken: token }))
      .rejects.toMatchObject({ code: 'invalid_configuration' })
  })

  test('checks endpoint URLs before signing', async () => {
    await expect(createAltIdLoginRequest({ ...options(), redirectUri: 'https://idun.example/complete?response_code=preset' }))
      .rejects.toMatchObject({ code: 'invalid_configuration' })
    await expect(createAltIdLoginRequest({ ...options(), requestUri: 'http://idun.example/request' }))
      .rejects.toMatchObject({ code: 'invalid_configuration' })
  })
})

describe('same-device redirect completion', () => {
  test('returns identity claims only to the initiating browser, once', async () => {
    const { session, responseCode, reply, loginStore } = await pendingLogin()
    expect(reply.browser).toBe('safari')
    expect(reply).not.toHaveProperty('claims')
    expect(await completeAltIdLogin({ responseCode, browserSessionId: session.browserSessionId, loginStore, clock })).toEqual(identity)
    await expect(completeAltIdLogin({ responseCode, browserSessionId: session.browserSessionId, loginStore, clock }))
      .rejects.toMatchObject({ code: 'invalid_response' })
  })

  for (const browserSessionId of [undefined, 'attacker-browser-session']) {
    test(`rejects and consumes a completion code with ${browserSessionId ? 'another' : 'no'} browser session`, async () => {
      const { session, responseCode, loginStore } = await pendingLogin()
      await expect(completeAltIdLogin({ responseCode, browserSessionId, loginStore, clock }))
        .rejects.toMatchObject({ code: 'invalid_response' })
      await expect(completeAltIdLogin({ responseCode, browserSessionId: session.browserSessionId, loginStore, clock }))
        .rejects.toMatchObject({ code: 'invalid_response' })
    })
  }

  test('rejects an expired completion code', async () => {
    const { session, responseCode, loginStore } = await pendingLogin()
    await expect(completeAltIdLogin({
      responseCode, browserSessionId: session.browserSessionId, loginStore, clock: () => session.presentation.expiresAt
    })).rejects.toMatchObject({ code: 'invalid_response' })
  })

  test('allows only one simultaneous completion', async () => {
    const { session, responseCode, loginStore } = await pendingLogin()
    const input = { responseCode, browserSessionId: session.browserSessionId, loginStore, clock }
    const results = await Promise.allSettled([completeAltIdLogin(input), completeAltIdLogin(input)])
    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1)
  })

  test('does not let the same wallet POST create a second completion code', async () => {
    const { session } = await createAltIdLoginRequest(options())
    const input = { session, response: await walletResponse(session), backend, ...stores(), clock }
    await receiveAltIdLoginResponse(input)
    await expect(receiveAltIdLoginResponse(input)).rejects.toMatchObject({ code: 'replayed_response' })
  })
})
