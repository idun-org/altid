import { createMdocQuery, VerificationError } from '@idun/eudi-verifier'
import type { MdocQuery } from '@idun/eudi-verifier'

export const ALTID_PID_DOCTYPE = 'eu.europa.ec.eudi.pid.1'
export const ALTID_DANISH_NAMESPACE = 'eu.europa.ec.eudi.pid.dk.1'

export const ALTID_WALLET_URLS = Object.freeze({
  test: 'https://app.test.tegnebog.dk/oid4vp',
  production: 'https://app.tegnebog.dk/oid4vp'
})

export type AltIdEnvironment = keyof typeof ALTID_WALLET_URLS
export type AltIdBrowser = 'app' | 'safari' | 'brave' | 'duck' | 'chrome' | 'edge' | 'firefox' | 'opera' | 'samsung'

export type AltIdIdentityAttribute =
  | 'full_name' | 'family_name' | 'given_name' | 'birth_date' | 'birth_place'
  | 'nationality' | 'resident_address' | 'personal_administrative_number'
  | 'expiry_date' | 'issuing_authority' | 'issuing_country'

const attributes = new Set<AltIdIdentityAttribute>([
  'full_name', 'family_name', 'given_name', 'birth_date', 'birth_place', 'nationality',
  'resident_address', 'personal_administrative_number', 'expiry_date', 'issuing_authority', 'issuing_country'
])

export interface AltIdIdentityClaim {
  readonly attribute: AltIdIdentityAttribute
  readonly retain: boolean
}

/** No default personal data request. Applications choose the minimum required claims. */
export function createAltIdIdentityQuery(claims: readonly AltIdIdentityClaim[]): MdocQuery {
  return createMdocQuery({
    id: 'identity',
    docType: ALTID_PID_DOCTYPE,
    claims: claims.map(({ attribute, retain }) => {
      if (!attributes.has(attribute)) {
        throw new VerificationError('invalid_configuration', 'Unsupported AltID identity attribute')
      }
      return {
        path: [attribute === 'full_name' ? ALTID_DANISH_NAMESPACE : ALTID_PID_DOCTYPE, attribute],
        intent_to_retain: retain
      }
    })
  })
}
