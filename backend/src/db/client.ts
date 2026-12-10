import { X509Certificate } from 'node:crypto'
import { isIP } from 'node:net'
import postgres from 'postgres'

let sql: postgres.Sql | undefined

export class DatabaseNotConfiguredError extends Error {
  constructor() {
    super('DATABASE_URL is not set')
    this.name = 'DatabaseNotConfiguredError'
  }
}

// Fixed codes only: neither the PEM nor the connection string may end up in logs.
export class DatabaseTlsConfigurationError extends Error {
  constructor(public code: 'DATABASE_TLS_CA_INVALID' | 'DATABASE_TLS_HOST_UNSUPPORTED') {
    super(code)
    this.name = 'DatabaseTlsConfigurationError'
  }
}

// Replaces whatever parsing or client construction threw. Node's ERR_INVALID_URL carries the whole
// connection string in `input`, so the original error is deliberately not kept (no `cause`).
export class DatabaseConfigurationError extends Error {
  readonly code = 'DATABASE_CONFIG_INVALID'
  constructor() {
    super('DATABASE_CONFIG_INVALID')
    this.name = 'DatabaseConfigurationError'
  }
}

// postgres.js 3.4.9 accepts some strings with unencoded characters in the password and then treats
// pieces of it as host, port or database name, which later connection errors would print.
function assertUnambiguousUrl(connectionString: string): void {
  const parts = /^\s*postgres(?:ql)?:\/\/[^/?#]*(.*)$/is.exec(connectionString)
  // An "@" after the authority means "/", "?" or "#" cut the user info short.
  if (!parts || parts[1].includes('@')) throw new DatabaseConfigurationError()

  // The host part as parseUrl() in postgres.js takes it: only "/" and "?" end it (not "#"), and it
  // starts after the FIRST "@". It is percent-decoded before being searched for "," (host list) and
  // "/" (socket path), the latter only within a host list. If a raw "@" is still in there, part of the
  // password is too, and a "," or "%2C" would turn that part into host names or a socket path.
  const authority = connectionString.slice(connectionString.indexOf('://') + 3).split(/[?/]/)[0]
  const hosts = authority.slice(authority.indexOf('@') + 1)
  if (hosts.includes('@') && decodeURIComponent(hosts).includes(',')) {
    throw new DatabaseConfigurationError()
  }
}

const PEM_CERTIFICATE = /-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----/g

// Accepts one or more certificates and nothing else (no private key, no stray text).
function checkedCaPem(pem: string): string {
  const blocks = pem.match(PEM_CERTIFICATE)
  if (!blocks || pem.replace(PEM_CERTIFICATE, '').trim() !== '') {
    throw new DatabaseTlsConfigurationError('DATABASE_TLS_CA_INVALID')
  }
  try {
    for (const block of blocks) new X509Certificate(block)
  } catch {
    throw new DatabaseTlsConfigurationError('DATABASE_TLS_CA_INVALID')
  }
  return pem
}

// DATABASE_TLS_CA_PEM is the CA of the business DB (DATABASE_URL) only. The backup control DB has its
// own BACKUP_CONTROL_TLS_CA_PEM (src/backup/control.ts); neither falls back to the other.
function createClient(connectionString: string): postgres.Sql {
  // prepare: false — DATABASE_URL may point at Supabase's pooled connection
  // (PgBouncer/Supavisor in transaction mode), which doesn't guarantee a
  // prepared statement survives across queries on the same logical
  // connection. Without this, queries intermittently fail with "prepared
  // statement ... does not exist" (SQLSTATE 26000).
  assertUnambiguousUrl(connectionString)
  const pem = process.env.DATABASE_TLS_CA_PEM
  if (!pem) {
    return postgres(connectionString, { prepare: false })
  }

  // An explicit ssl option takes precedence over sslmode / PGSSL in postgres.js, so
  // "disable", "require" etc. cannot turn verification off while a CA is configured.
  const client = postgres(connectionString, {
    prepare: false,
    ssl: { rejectUnauthorized: true, ca: checkedCaPem(pem) },
  })
  // postgres.js 3.4.9 sends no servername for an IP address, and Node then does not verify the
  // certificate against the address actually dialled. Require a single DNS host name.
  // (client.options is what postgres.js parsed; nothing has connected yet.)
  const { host, path } = client.options as unknown as { host: string[]; path?: string | false }
  if (path || host.length !== 1 || isIP(host[0])) {
    throw new DatabaseTlsConfigurationError('DATABASE_TLS_HOST_UNSUPPORTED')
  }
  return client
}

// Must connect as the sobae_ops_executor role, which only has EXECUTE on the
// console.fn_* SECURITY DEFINER functions and SELECT on console.v_organization_summary
// — no direct table DML. Queries must schema-qualify (console.*); the objects live in
// the `console` schema, not `public`. See sobae_lifecycle_management_design_doc.md and sql/.
export function getSql(): postgres.Sql {
  const connectionString = process.env.DATABASE_URL
  if (!connectionString) {
    throw new DatabaseNotConfiguredError()
  }
  if (!sql) {
    try {
      sql = createClient(connectionString)
    } catch (err) {
      // Only errors created in this file leave here: they carry a fixed code and nothing else.
      if (err instanceof DatabaseTlsConfigurationError) throw err
      throw new DatabaseConfigurationError()
    }
  }
  return sql
}
