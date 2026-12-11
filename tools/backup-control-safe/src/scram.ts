// The server receives a SCRAM verifier, never the password: ALTER ROLE statements can be logged.
import { createHash, createHmac, pbkdf2Sync, randomBytes } from 'node:crypto'
import { ControlSafeError } from './errors.ts'

// Printable ASCII only, so that no SASLprep normalisation is involved on either side.
export function assertRuntimePassword(password: string): void {
  if (!/^[\x21-\x7e]{24,128}$/.test(password)) throw new ControlSafeError('CONTROL_PASSWORD_POLICY')
}

export function scramVerifier(password: string, salt: Buffer = randomBytes(16), iterations = 4096): string {
  assertRuntimePassword(password)
  const salted = pbkdf2Sync(password, salt, iterations, 32, 'sha256')
  const key = (label: string) => createHmac('sha256', salted).update(label).digest()
  const stored = createHash('sha256').update(key('Client Key')).digest()
  return `SCRAM-SHA-256$${iterations}:${salt.toString('base64')}$${stored.toString('base64')}:${key('Server Key').toString('base64')}`
}
