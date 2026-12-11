// Connection boundary of the backup control DB, shared by the API (control.ts) and by
// tools/backup-control-safe. The whole connection string must match one narrow shape, and the
// driver receives the already separated values, never the string: nothing is parsed twice.
import { X509Certificate } from 'node:crypto'
import { isIP } from 'node:net'

export type ControlConnectionCode =
  'CONTROL_URL_INVALID' | 'CONTROL_HOST_UNSUPPORTED' | 'CONTROL_CA_INVALID' | 'CONTROL_BINDING_MISMATCH'

// Fixed code only: no cause, no input.
export class ControlConnectionError extends Error {
  readonly code: ControlConnectionCode
  constructor(code: ControlConnectionCode) {
    super(code)
    this.name = 'ControlConnectionError'
    this.code = code
  }
}

export interface ControlConnectionOptions {
  host: string
  port: number
  database: string
  username: string
  password: string
  ssl: { rejectUnauthorized: true; ca?: string }
}

// user[:password]@host[:port]/database?sslmode=verify-full and nothing else. Reserved characters in
// the password must be percent-encoded. No query override, no fragment, no host list, no brackets.
const URL_SHAPE =
  /^postgres(?:ql)?:\/\/([A-Za-z0-9._-]+)(?::((?:[A-Za-z0-9._~!$&'()*+;=-]|%[0-9A-Fa-f]{2})*))?@([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?\/([A-Za-z0-9_-]+)\?sslmode=verify-full$/

// A DNS name whose last label starts with a letter, so that no spelling of an IPv4 address
// ("127.1", "0x7f.0.0.1", "2130706433") passes. postgres.js sends no servername for an IP address
// and Node then does not check the certificate against the address actually dialled.
const DNS_NAME = /^(?:localhost|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61})$/

const PEM_CERTIFICATE = /-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----/g

export function checkedControlCa(pem: string): string {
  const blocks = pem.match(PEM_CERTIFICATE)
  if (!blocks || pem.replace(PEM_CERTIFICATE, '').trim() !== '') throw new ControlConnectionError('CONTROL_CA_INVALID')
  try {
    for (const block of blocks) new X509Certificate(block)
  } catch {
    throw new ControlConnectionError('CONTROL_CA_INVALID')
  }
  return pem
}

export function parseControlConnection(url: string, ca: string | undefined, projectRef: string): ControlConnectionOptions {
  const parts = URL_SHAPE.exec(url)
  if (!parts) throw new ControlConnectionError('CONTROL_URL_INVALID')
  const [, username, rawPassword = '', host, rawPort = '5432', database] = parts
  let password: string
  try {
    password = decodeURIComponent(rawPassword)
  } catch {
    throw new ControlConnectionError('CONTROL_URL_INVALID')
  }
  const port = Number(rawPort)
  if (port < 1 || port > 65535) throw new ControlConnectionError('CONTROL_URL_INVALID')
  if (isIP(host) || !DNS_NAME.test(host)) throw new ControlConnectionError('CONTROL_HOST_UNSUPPORTED')
  // Supabase names the project in the host (direct) or in the user name (pooler). A different
  // project is refused; other host names are left to the certificate check and the DB binding.
  if (host.endsWith('.supabase.co') && host !== `db.${projectRef}.supabase.co`)
    throw new ControlConnectionError('CONTROL_BINDING_MISMATCH')
  if (host.endsWith('.pooler.supabase.com') && !username.endsWith(`.${projectRef}`))
    throw new ControlConnectionError('CONTROL_BINDING_MISMATCH')
  return {
    host,
    port,
    database,
    username,
    password,
    ssl: { rejectUnauthorized: true, ...(ca ? { ca: checkedControlCa(ca) } : {}) },
  }
}
