import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { X509Certificate } from 'node:crypto'
import { base64url, importPKCS8, SignJWT } from 'jose'
import { AltIdCredentialError, loadAltIdPkcs12 } from '../src/credentials.js'

const password = 'synthetic-pkcs12-password'
const fixture = (name: string) => new URL(`./fixtures/${name}`, import.meta.url)
let pkcs12: Uint8Array
let registeredCertificate: Uint8Array
let token: string
let directory: string
let tokenPath: string

beforeAll(async () => {
  pkcs12 = new Uint8Array(await Bun.file(fixture('test-verifier.p12')).arrayBuffer())
  registeredCertificate = new Uint8Array(await Bun.file(fixture('test-verifier.cer')).arrayBuffer())
  const certificate = new X509Certificate(registeredCertificate)
  const key = await importPKCS8(await Bun.file(fixture('test-verifier-key.pem')).text(), 'RS256')
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(certificate.raw)))
  token = await new SignJWT({}).setSubject(`x509_hash:${base64url.encode(hash)}`)
    .setExpirationTime(Math.floor(Date.now() / 1000) + 3600).setProtectedHeader({ alg: 'RS256' }).sign(key)
  directory = await mkdtemp(join(tmpdir(), 'idun-pkcs12-test-'))
  tokenPath = join(directory, 'token.txt')
  await writeFile(tokenPath, token, { mode: 0o600 })
})

afterAll(async () => {
  if (directory) await rm(directory, { recursive: true, force: true })
})

describe('encrypted PKCS#12 credentials', () => {
  test('matches the uploaded DER certificate and excludes the root', async () => {
    const result = await loadAltIdPkcs12({ pkcs12, password, registeredCertificate })
    expect(result.certificateChainPem).toHaveLength(1)
    expect(new X509Certificate(result.certificateChainPem[0]!).raw.equals(Buffer.from(registeredCertificate))).toBe(true)
    expect(result.signingKey.extractable).toBe(false)
    expect(result.signingKey.algorithm.name).toBe('RSASSA-PKCS1-v1_5')
  })

  test('also accepts the uploaded certificate in PEM form', async () => {
    const result = await loadAltIdPkcs12({
      pkcs12, password, registeredCertificate: await Bun.file(fixture('test-verifier.pem')).text()
    })
    expect(result.certificateChainPem).toHaveLength(1)
  })

  test('can select a unique signing identity when no registered certificate is supplied', async () => {
    expect((await loadAltIdPkcs12({ pkcs12, password })).certificateChainPem).toHaveLength(1)
  })

  test('rejects a wrong password with a safe error', async () => {
    await expect(loadAltIdPkcs12({ pkcs12, password: 'wrong-password', registeredCertificate }))
      .rejects.toBeInstanceOf(AltIdCredentialError)
  })

  test('rejects another certificate even when the container and password are valid', async () => {
    await expect(loadAltIdPkcs12({
      pkcs12, password, registeredCertificate: await Bun.file(fixture('test-root.pem')).text()
    })).rejects.toThrow('does not uniquely match')
  })

  test('rejects a modified container rather than skipping its integrity check', async () => {
    const modified = Uint8Array.from(pkcs12)
    modified[modified.length - 1] = modified[modified.length - 1]! ^ 1
    await expect(loadAltIdPkcs12({ pkcs12: modified, password, registeredCertificate }))
      .rejects.toBeInstanceOf(AltIdCredentialError)
  })

  test('rejects malformed input without echoing its contents', async () => {
    const marker = 'private-input-must-not-be-in-errors'
    try {
      await loadAltIdPkcs12({ pkcs12: new TextEncoder().encode(marker), password })
      throw new Error('Expected failure')
    } catch (error) {
      expect(error).toBeInstanceOf(AltIdCredentialError)
      expect(String(error)).not.toContain(marker)
      expect(String(error)).not.toContain(password)
    }
  })

  test('reports a missing OpenSSL executable without a raw process error', async () => {
    await expect(loadAltIdPkcs12({ pkcs12, password, opensslPath: '/nonexistent/idun-test-openssl' }))
      .rejects.toBeInstanceOf(AltIdCredentialError)
  })

  test('rejects line breaks in passwords rather than truncating them', async () => {
    await expect(loadAltIdPkcs12({ pkcs12, password: `${password}\nignored` }))
      .rejects.toThrow('one line')
  })
})

describe('credential-check CLI', () => {
  function run(enteredPassword: string, extra: Record<string, string> = {}) {
    const result = Bun.spawnSync([process.execPath, 'run',
      decodeURIComponent(new URL('../scripts/check-credentials.ts', import.meta.url).pathname), '--password-stdin'], {
      cwd: directory,
      env: {
        PATH: process.env.PATH ?? '', NODE_ENV: 'test', ALTID_ENVIRONMENT: 'test',
        ALTID_REGISTRATION_TOKEN_FILE: tokenPath,
        ALTID_PKCS12_FILE: decodeURIComponent(fixture('test-verifier.p12').pathname),
        ALTID_REGISTERED_CERTIFICATE_FILE: decodeURIComponent(fixture('test-verifier.cer').pathname),
        ...extra
      },
      stdin: Buffer.from(`${enteredPassword}\n`), stdout: 'pipe', stderr: 'pipe', timeout: 5000
    })
    const output = result.stdout.toString() + result.stderr.toString()
    expect(output).not.toContain(token)
    expect(output).not.toContain(enteredPassword)
    expect(output).not.toContain('BEGIN PRIVATE KEY')
    return { exitCode: result.exitCode, output }
  }

  test('checks encrypted credentials without exposing secrets in output', () => {
    const result = run(password)
    expect(result.exitCode).toBe(0)
    expect(result.output).toContain('consistency checks passed')
  })

  test('reports a wrong password without showing raw OpenSSL errors', () => {
    const result = run('wrong-password')
    expect(result.exitCode).toBe(1)
    expect(result.output).toContain('Could not open PKCS#12')
    expect(result.output).not.toContain('error:')
  })

  test('does not trim leading/trailing password spaces', () => {
    expect(run(` ${password} `).exitCode).toBe(1)
  })

  test('rejects conflicting PEM and PKCS#12 configuration', () => {
    const result = run(password, { ALTID_SIGNING_PRIVATE_KEY_FILE: 'another-file.pem' })
    expect(result.exitCode).toBe(1)
    expect(result.output).toContain('not both')
  })
})
