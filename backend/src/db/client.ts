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
    sql = createClient(connectionString)
  }
  return sql
}
