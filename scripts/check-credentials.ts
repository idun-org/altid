import { importPKCS8 } from 'jose'
import { VerificationError } from '@idun/eudi-verifier'
import { createAltIdLoginRequest } from '../src/index.js'
import { AltIdCredentialError, loadAltIdPkcs12 } from '../src/credentials.js'
import { readPkcs12Password } from './password.js'

function required(name: string): string {
  const value = Bun.env[name]?.trim()
  if (!value) throw new Error(`Missing ${name}`)
  return value
}

async function readCredential(variable: string, label: string): Promise<string> {
  const path = required(variable)
  try {
    const file = Bun.file(path)
    if (file.size > 262_144) throw new Error('Oversized credential')
    return (await file.text()).trim()
  } catch {
    throw new Error(`Could not read the ${label} file (maximum 256 KiB)`)
  }
}

async function checkCredentials(): Promise<void> {
  const environment = required('ALTID_ENVIRONMENT')
  if (environment !== 'test' && environment !== 'production') {
    throw new Error('ALTID_ENVIRONMENT must be test or production')
  }
  const registrationToken = await readCredential('ALTID_REGISTRATION_TOKEN_FILE', 'registration token')
  let certificateChainPem: string[]
  let signingKey: CryptoKey
  if (Bun.env.ALTID_PKCS12_FILE?.trim()) {
    if (Bun.env.ALTID_SIGNING_PRIVATE_KEY_FILE?.trim() || Bun.env.ALTID_SIGNING_CERTIFICATE_CHAIN_FILE?.trim()) {
      throw new AltIdCredentialError('Choose either a PKCS#12 container or PEM credentials, not both')
    }
    const pkcs12 = await readBinaryCredential('ALTID_PKCS12_FILE', 'PKCS#12')
    const registeredCertificate = await readBinaryCredential('ALTID_REGISTERED_CERTIFICATE_FILE', 'registered certificate')
    const credentials = await loadAltIdPkcs12({
      pkcs12, registeredCertificate, password: await readPkcs12Password(),
      ...(Bun.env.ALTID_OPENSSL_PATH?.trim() ? { opensslPath: Bun.env.ALTID_OPENSSL_PATH.trim() } : {})
    })
    certificateChainPem = credentials.certificateChainPem
    signingKey = credentials.signingKey
  } else {
    const certificateBundle = await readCredential('ALTID_SIGNING_CERTIFICATE_CHAIN_FILE', 'certificate chain')
    const privateKeyPem = await readCredential('ALTID_SIGNING_PRIVATE_KEY_FILE', 'signing key')
    certificateChainPem = certificateBundle.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? []
    if (!certificateChainPem.length) throw new Error('No PEM certificates found in the certificate-chain file')
    try {
      signingKey = await importPKCS8(privateKeyPem, 'RS256')
    } catch {
      throw new Error('The local checker requires an unencrypted RSA PKCS#8 PEM key')
    }
  }

  // Sign and locally verify an ephemeral request. No network request is made.
  // Do not print the returned request, which contains the registration token.
  await createAltIdLoginRequest({
    environment, registrationToken, certificateChainPem, signingKey,
    claims: [{ attribute: 'full_name', retain: false }],
    requestUri: 'https://verifier.invalid/credential-check/request',
    responseUri: 'https://verifier.invalid/credential-check/response',
    redirectUri: 'https://verifier.invalid/credential-check/complete',
    browserSessionId: crypto.randomUUID(), browser: 'app'
  })

  console.log(`AltID local credential consistency checks passed. Configured wallet: ${environment}.`)
  console.log('The RSA key matches the certificate, and the token subject matches its certificate hash.')
  console.log('The token and supplied certificates cover the presentation request lifetime.')
  console.log('No credentials, requests or personal claims were printed or sent over the network.')
  console.log('RPR authenticity/status, registry-environment matching and wallet interoperability are not checked.')
}

try {
  await checkCredentials()
} catch (error) {
  // Known messages are deliberately static. Never print raw JOSE, file or key errors.
  const message = error instanceof VerificationError || error instanceof AltIdCredentialError ? error.message :
    error instanceof Error && (
      error.message.startsWith('Missing ALTID_') ||
      error.message.startsWith('Could not read the ') ||
      error.message === 'ALTID_ENVIRONMENT must be test or production' ||
      error.message === 'No PEM certificates found in the certificate-chain file' ||
      error.message === 'The local checker requires an unencrypted RSA PKCS#8 PEM key'
    ) ? error.message : 'Local credential check failed'
  console.error(message)
  process.exitCode = 1
}

async function readBinaryCredential(variable: string, label: string): Promise<Uint8Array> {
  const path = required(variable)
  try {
    const file = Bun.file(path)
    if (file.size > 1_048_576) throw new Error('Oversized credential')
    return new Uint8Array(await file.arrayBuffer())
  } catch {
    throw new Error(`Could not read the ${label} file (maximum 1 MiB)`)
  }
}
