// Only fixed codes, object names, counts and hashes ever leave the runner. Driver errors are
// reduced to a code and an SQLSTATE; their message, query and cause are dropped.
export class ControlSafeError extends Error {
  readonly code: string
  readonly detail: Record<string, unknown>
  constructor(code: string, detail: Record<string, unknown> = {}) {
    super(code)
    this.name = 'ControlSafeError'
    this.code = code
    this.detail = detail
  }
}

const TLS_CODES = /^(ERR_TLS_|SELF_SIGNED|DEPTH_ZERO|UNABLE_TO_|CERT_|HOSTNAME_MISMATCH)/
const NETWORK_CODES = /^(ECONNREFUSED|ECONNRESET|ENOTFOUND|EAI_AGAIN|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|CONNECT_TIMEOUT|CONNECTION_[A-Z_]+)$/

export function safeError(error: unknown): ControlSafeError {
  if (error instanceof ControlSafeError) return error
  const value = (error ?? {}) as { code?: unknown; message?: unknown }
  const code = typeof value.code === 'string' ? value.code : ''
  // Messages raised by our own SQL (P0001) are fixed identifiers.
  if (code === 'P0001' && typeof value.message === 'string' && /^(CONTROL|BACKUP)_[A-Z_]{1,60}$/.test(value.message))
    return new ControlSafeError(value.message)
  if (TLS_CODES.test(code)) return new ControlSafeError('CONTROL_TLS_REJECTED')
  if (NETWORK_CODES.test(code)) return new ControlSafeError('CONTROL_CONNECT_FAILED')
  if (/^[0-9A-Z]{5}$/.test(code)) return new ControlSafeError('CONTROL_DATABASE_ERROR', { sqlstate: code })
  return new ControlSafeError('CONTROL_UNEXPECTED')
}
