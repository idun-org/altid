import { spawn } from 'node:child_process'
import { createPrivateKey, X509Certificate } from 'node:crypto'
import type { Writable } from 'node:stream'
import { importPKCS8 } from 'jose'

export class AltIdCredentialError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'AltIdCredentialError'
  }
}

/** Local Node/Bun adapter. Requires OpenSSL 3+ on macOS/Linux. No files are written. */
export async function loadAltIdPkcs12(input: {
  pkcs12: Uint8Array
  password: string
  /** The exact .cer uploaded during registration, in DER or PEM form. */
  registeredCertificate?: Uint8Array | string
  /** Trusted executable path only. This is never interpreted by a shell. */
  opensslPath?: string
}): Promise<{ certificateChainPem: string[], signingKey: CryptoKey }> {
  if (process.platform === 'win32') {
    throw new AltIdCredentialError('The PKCS#12 adapter currently supports macOS and Linux')
  }
  if (!input.pkcs12.length || input.pkcs12.length > 1_048_576) {
    throw new AltIdCredentialError('The PKCS#12 container must be nonempty and at most 1 MiB')
  }
  if (/[\r\n\0]/.test(input.password) || Buffer.byteLength(input.password, 'utf8') > 1023) {
    throw new AltIdCredentialError('The PKCS#12 password must fit on one line and be at most 1023 UTF-8 bytes')
  }
  const pem = await decryptContainer(input.pkcs12, input.password, input.opensslPath ?? 'openssl')
  const keys = pem.match(/-----BEGIN PRIVATE KEY-----[\s\S]*?-----END PRIVATE KEY-----/g) ?? []
  const certificates = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? []
  if (keys.length !== 1 || !certificates.length) {
    throw new AltIdCredentialError('The PKCS#12 container must contain exactly one private key and its certificate')
  }
  try {
    const key = createPrivateKey(keys[0]!)
    if (key.asymmetricKeyType !== 'rsa') {
      throw new AltIdCredentialError('AltID request signing requires an RSA private key')
    }
    const unique = new Map(certificates.map((cert) => {
      const parsed = new X509Certificate(cert)
      return [parsed.raw.toString('base64'), parsed] as const
    }))
    const certs = [...unique.values()]
    const matching = certs.filter((cert) => cert.checkPrivateKey(key))
    const registered = input.registeredCertificate === undefined ? undefined :
      new X509Certificate(input.registeredCertificate)
    const leaf = registered ? matching.find((cert) => cert.raw.equals(registered.raw)) :
      matching.length === 1 ? matching[0] : undefined
    if (!leaf) {
      throw new AltIdCredentialError('The uploaded certificate does not uniquely match the PKCS#12 signing key')
    }
    const chain = [leaf]
    const remaining = new Set(certs.filter((cert) => cert !== leaf))
    let current = leaf
    while (true) {
      if (current.subject === current.issuer && current.verify(current.publicKey)) {
        if (current === leaf) throw new AltIdCredentialError('A self-signed certificate cannot be the AltID signing leaf')
        chain.pop()
        break
      }
      const issuers = [...remaining].filter((cert) => current.checkIssued(cert) && current.verify(cert.publicKey))
      if (issuers.length > 1) throw new AltIdCredentialError('The PKCS#12 certificate chain is ambiguous')
      const issuer = issuers[0]
      if (!issuer) break
      chain.push(issuer)
      remaining.delete(issuer)
      current = issuer
    }
    return {
      certificateChainPem: chain.map((cert) => cert.toString()),
      signingKey: await importPKCS8(keys[0]!, 'RS256')
    }
  } catch (error) {
    if (error instanceof AltIdCredentialError) throw error
    throw new AltIdCredentialError('Could not import the PKCS#12 signing key and certificates')
  }
}

function decryptContainer(pkcs12: Uint8Array, password: string, executable: string): Promise<string> {
  return new Promise((resolve, reject) => {
    // Binary container on stdin, password on fd 3. Neither appears in argv/env.
    // No -nomacver or -legacy fallback: preserve integrity checks and current algorithms.
    let child: ReturnType<typeof spawn>
    try {
      child = spawn(executable, ['pkcs12', '-passin', 'fd:3', '-noenc'], {
        stdio: ['pipe', 'pipe', 'pipe', 'pipe'], windowsHide: true
      })
    } catch {
      reject(new AltIdCredentialError('OpenSSL could not be started. Install OpenSSL 3+ or configure its executable path'))
      return
    }
    const passwordPipe = child.stdio[3] as Writable | null
    const chunks: Buffer[] = []
    let outputBytes = 0
    let errorBytes = 0
    let settled = false
    const timer = setTimeout(() => fail('OpenSSL did not finish within 10 seconds'), 10_000)
    function fail(message = 'Could not open PKCS#12: check its password, format and supported encryption') {
      if (settled) return
      settled = true
      clearTimeout(timer)
      child.kill('SIGKILL')
      reject(new AltIdCredentialError(message))
    }
    child.on('error', () => fail('OpenSSL could not be started. Install OpenSSL 3+ or configure its executable path'))
    if (!child.stdin || !child.stdout || !child.stderr || !passwordPipe) {
      fail('OpenSSL could not be started. Install OpenSSL 3+ or configure its executable path')
      return
    }
    child.stdin!.on('error', () => fail())
    passwordPipe.on('error', () => fail())
    child.stdout!.on('data', (chunk: Buffer) => {
      if (settled) return
      outputBytes += chunk.length
      if (outputBytes > 2_097_152) return fail('OpenSSL output exceeded the credential size limit')
      chunks.push(chunk)
    })
    // Consume stderr without exposing it or retaining raw errors containing key material.
    child.stderr!.on('data', (chunk: Buffer) => {
      errorBytes += chunk.length
      if (errorBytes > 65_536) fail('OpenSSL diagnostic output exceeded the credential size limit')
    })
    child.on('close', (code) => {
      if (settled) return
      if (code !== 0) return fail()
      settled = true
      clearTimeout(timer)
      resolve(Buffer.concat(chunks).toString('utf8'))
    })
    child.stdin!.end(pkcs12)
    passwordPipe.end(`${password}\n`, 'utf8')
  })
}
