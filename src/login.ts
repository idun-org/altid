import { randomToken, requireHttps, VerificationError, verifyEncryptedPresentation } from '@idun/eudi-verifier'
import type { Clock, MdocVerificationBackend, ReplayGuard, VerifiedMdoc } from '@idun/eudi-verifier'
import { ALTID_PID_DOCTYPE } from './profile.js'
import type { AltIdLoginSession } from './request.js'

export interface PendingAltIdLogin {
  readonly responseCode: string
  readonly browserSessionId: string
  readonly createdAt: number
  readonly expiresAt: number
  readonly presentation: VerifiedMdoc
}

export interface AltIdLoginStore {
  /** Store briefly on the server. Do not log or expose the claims. */
  savePending(login: PendingAltIdLogin): Promise<void>
  /** Atomically remove and return the record, even on a failed binding check. */
  takePending(responseCode: string): Promise<PendingAltIdLogin | undefined>
}

/** Handle the wallet POST. A valid wallet response does not itself log a browser in. */
export async function receiveAltIdLoginResponse(input: {
  session: AltIdLoginSession
  response: string
  backend: MdocVerificationBackend
  replayGuard: ReplayGuard
  loginStore: AltIdLoginStore
  clock?: Clock
}): Promise<{ redirect_uri: string, browser: AltIdLoginSession['browser'] }> {
  const { session } = input
  requireHttps(session.redirectUri)
  if (session.presentation.query.credentials[0].meta.doctype_value !== ALTID_PID_DOCTYPE) {
    throw new VerificationError('invalid_configuration', 'AltID login requires an identity presentation')
  }
  const presentation = await verifyEncryptedPresentation({
    session: session.presentation, response: input.response, backend: input.backend,
    replayGuard: input.replayGuard,
    ...(input.clock ? { clock: input.clock } : {})
  })
  const responseCode = randomToken()
  await input.loginStore.savePending(Object.freeze({
    responseCode, browserSessionId: session.browserSessionId, presentation,
    createdAt: (input.clock ?? Date.now)(), expiresAt: session.presentation.expiresAt
  }))
  const redirect = new URL(session.redirectUri)
  redirect.searchParams.set('response_code', responseCode)
  return { redirect_uri: redirect.toString(), browser: session.browser }
}

/** Call only on the browser redirect, using the initiating session's server-side id. */
export async function completeAltIdLogin(input: {
  responseCode: string
  browserSessionId: string | undefined
  loginStore: AltIdLoginStore
  clock?: Clock
}): Promise<VerifiedMdoc> {
  // Consume first: an absent/wrong cookie must also invalidate the response code.
  const pending = await input.loginStore.takePending(input.responseCode)
  const now = (input.clock ?? Date.now)()
  if (!pending || !input.browserSessionId || pending.browserSessionId !== input.browserSessionId ||
    !Number.isFinite(now) || now < pending.createdAt || now >= pending.expiresAt) {
    throw new VerificationError('invalid_response', 'Login completion failed')
  }
  return pending.presentation
}
