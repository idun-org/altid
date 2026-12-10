import { X509Certificate } from 'node:crypto'
import { base64url, decodeJwt, jwtVerify, SignJWT } from 'jose'
import {
  createPresentationSession, requireHttps, VerificationError
} from '@idun/eudi-verifier'
import type { Clock, PresentationSession } from '@idun/eudi-verifier'
import { ALTID_WALLET_URLS, createAltIdIdentityQuery } from './profile.js'
import type { AltIdBrowser, AltIdEnvironment, AltIdIdentityClaim } from './profile.js'

export interface AltIdLoginSession {
  readonly presentation: PresentationSession
  readonly browserSessionId: string
  readonly redirectUri: string
  readonly browser: AltIdBrowser
}

/** Certificate chain is the OCES leaf followed by intermediates, excluding the root. */
export async function createAltIdLoginRequest(input: {
  environment: AltIdEnvironment
  certificateChainPem: readonly string[]
  signingKey: CryptoKey
  registrationToken: string
  claims: readonly AltIdIdentityClaim[]
  requestUri: string
  responseUri: string
  redirectUri: string
  /** Opaque id from the initiating server-side HTTP session, never a request parameter. */
  browserSessionId: string
  browser: AltIdBrowser
  ttlSeconds?: number
  clock?: Clock
}): Promise<{
  session: AltIdLoginSession
  walletUrl: string
  requestObjectJwt: string
}> {
  requireHttps(input.requestUri)
  requireHttps(input.redirectUri)
  const browserValues = ['app', 'safari', 'brave', 'duck', 'chrome', 'edge', 'firefox', 'opera', 'samsung']
  if (!input.browserSessionId.trim() || !browserValues.includes(input.browser) ||
    !Object.hasOwn(ALTID_WALLET_URLS, input.environment) || !input.certificateChainPem.length ||
    new URL(input.redirectUri).searchParams.has('response_code')) {
    throw new VerificationError('invalid_configuration', 'Invalid AltID login configuration')
  }
  const now = (input.clock ?? Date.now)()
  let chain: X509Certificate[]
  try {
    chain = input.certificateChainPem.map((pem) => new X509Certificate(pem))
  } catch (cause) {
    throw new VerificationError('invalid_configuration', 'Invalid signing certificate chain', { cause })
  }
  const leaf = chain[0]!
  for (const [index, cert] of chain.entries()) {
    if (now < Date.parse(cert.validFrom) || now >= Date.parse(cert.validTo) ||
      (cert.subject === cert.issuer && cert.verify(cert.publicKey))) {
      throw new VerificationError('invalid_configuration', 'Signing chain must be current and exclude its root')
    }
    const issuer = chain[index + 1]
    if (issuer && (!cert.checkIssued(issuer) || !cert.verify(issuer.publicKey))) {
      throw new VerificationError('invalid_configuration', 'Signing certificate chain is not ordered')
    }
  }
  const certificateHash = await crypto.subtle.digest('SHA-256', new Uint8Array(leaf.raw))
  const clientId = `x509_hash:${base64url.encode(new Uint8Array(certificateHash))}`
  // This is a consistency check of provisioned configuration, not RPR signature validation.
  let registration: ReturnType<typeof decodeJwt>
  try {
    registration = decodeJwt(input.registrationToken)
  } catch (cause) {
    throw new VerificationError('invalid_configuration', 'Invalid registration token', { cause })
  }
  if (registration.sub !== clientId || typeof registration.exp !== 'number' ||
    !Number.isFinite(registration.exp) || registration.exp * 1000 <= now) {
    throw new VerificationError('invalid_configuration', 'Registration token is expired or bound to another certificate')
  }
  const presentation = await createPresentationSession({
    clientId, responseUri: input.responseUri, query: createAltIdIdentityQuery(input.claims),
    ...(input.ttlSeconds !== undefined ? { ttlSeconds: input.ttlSeconds } : {}),
    clock: () => now
  })
  if (registration.exp * 1000 < presentation.expiresAt ||
    chain.some((cert) => Date.parse(cert.validTo) < presentation.expiresAt)) {
    throw new VerificationError('invalid_configuration', 'Signing credentials expire before this request')
  }
  let requestObjectJwt: string
  try {
    requestObjectJwt = await new SignJWT({
      client_id: clientId,
      response_type: 'vp_token',
      response_mode: 'direct_post.jwt',
      response_uri: presentation.responseUri,
      dcql_query: presentation.query,
      client_metadata: {
        encrypted_response_enc_values_supported: ['A128GCM', 'A256GCM'],
        jwks: { keys: [presentation.publicEncryptionJwk] },
        vp_formats_supported: { mso_mdoc: { issuerauth_alg_values: [-7], deviceauth_alg_values: [-7] } }
      },
      verifier_info: [{ format: 'dktb-rpr+jwt', data: input.registrationToken }],
      nonce: presentation.nonce,
      state: presentation.state
    })
      .setProtectedHeader({ alg: 'RS256', typ: 'oauth-authz-req+jwt', x5c: chain.map((cert) => cert.raw.toString('base64')) })
      .setIssuer(clientId)
      .setAudience('https://self-issued.me/v2')
      .setIssuedAt(Math.floor(now / 1000))
      .setExpirationTime(Math.floor(presentation.expiresAt / 1000))
      .sign(input.signingKey)
    // Detect a private key that does not match the provisioned OCES leaf.
    await jwtVerify(requestObjectJwt, leaf.publicKey, {
      algorithms: ['RS256'], issuer: clientId, audience: 'https://self-issued.me/v2', currentDate: new Date(now)
    })
  } catch (cause) {
    throw new VerificationError('invalid_configuration', 'Request signing key must match the RSA certificate', { cause })
  }
  const walletUrl = new URL(ALTID_WALLET_URLS[input.environment])
  walletUrl.searchParams.set('client_id', clientId)
  walletUrl.searchParams.set('request_uri', input.requestUri)
  return {
    session: Object.freeze({
      presentation, browserSessionId: input.browserSessionId, redirectUri: input.redirectUri, browser: input.browser
    }),
    walletUrl: walletUrl.toString(), requestObjectJwt
  }
}
