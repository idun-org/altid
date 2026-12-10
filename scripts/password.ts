import { AltIdCredentialError } from '../src/credentials.js'

/** Never accept passwords through arguments or environment variables. */
export async function readPkcs12Password(): Promise<string> {
  if (process.argv.includes('--password-stdin')) {
    const chunks: Buffer[] = []
    let size = 0
    for await (const chunk of process.stdin) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
      size += bytes.length
      if (size > 1025) throw new AltIdCredentialError('Password input exceeded the size limit')
      chunks.push(bytes)
    }
    return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '')
  }
  const stdin = process.stdin
  if (!stdin.isTTY) {
    throw new AltIdCredentialError('Run the credential check in a terminal to enter the PKCS#12 password privately')
  }
  return new Promise((resolve, reject) => {
    let password = ''
    const wasRaw = stdin.isRaw
    const decoder = new TextDecoder('utf-8', { fatal: true })
    function cleanup() {
      stdin.off('data', onData)
      stdin.off('error', onError)
      stdin.off('end', onEnd)
      stdin.setRawMode(wasRaw)
      stdin.pause()
      process.stderr.write('\n')
    }
    function onError() {
      cleanup()
      reject(new AltIdCredentialError('Password entry failed'))
    }
    function onEnd() {
      cleanup()
      reject(new AltIdCredentialError('Password entry cancelled'))
    }
    function onData(chunk: Buffer) {
      try {
        for (const char of decoder.decode(chunk, { stream: true })) {
          if (char === '\r' || char === '\n') {
            cleanup()
            resolve(password)
            return
          }
          if (char === '\u0003' || char === '\u0004' || char === '\u001b') {
            onEnd()
            return
          }
          if (char === '\u007f' || char === '\b') password = [...password].slice(0, -1).join('')
          else if (char >= ' ' && char !== '\u007f') password += char
          if (Buffer.byteLength(password, 'utf8') > 1023) {
            cleanup()
            reject(new AltIdCredentialError('Password input exceeded the size limit'))
            return
          }
        }
      } catch {
        onError()
      }
    }
    process.stderr.write('PKCS#12 password (hidden): ')
    stdin.setRawMode(true)
    stdin.on('data', onData)
    stdin.once('error', onError)
    stdin.once('end', onEnd)
    stdin.resume()
  })
}
