// The files that may be applied, in order, each registered with its checksum and statement count.
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { findForbidden } from '../../migrate-safe/src/sqlscan.ts'
import { ControlSafeError } from './errors.ts'

export interface Plan {
  sha256: string
  statements: number
  // 001 sets the owner membership to INHERIT FALSE and then creates tables in the owner's schema.
  // A superuser does not notice; Supabase's "postgres" is not a superuser and gets "permission
  // denied for schema backup_control". The file stays byte for byte: after this statement the
  // runner turns inheritance on, and back off after the last one, inside the same transaction.
  elevateOwnerAfter?: number
}

export const REGISTERED: Record<string, Plan> = {
  '001_control_plane.sql': {
    sha256: 'b8409adbbd8f30f7261fefb382bef593f6b4742a5eeffc67dc4ff19404fba255',
    statements: 23,
    elevateOwnerAfter: 2,
  },
  '002_operations_roles.sql': { sha256: '7a38741de3620700430b89764ba6290e1453fc38477dfaf600db1a9a89afa4f0', statements: 19 },
}

export const OWNER_INHERIT_ON = 'GRANT sobae_backup_control_owner TO current_user WITH INHERIT TRUE, SET TRUE'
export const OWNER_INHERIT_OFF = 'GRANT sobae_backup_control_owner TO current_user WITH INHERIT FALSE, SET TRUE'

export const sha256 = (data: Buffer | string): string => createHash('sha256').update(data).digest('hex')

// Splits at top-level ";" only. Comments, quotes and dollar-quoted bodies are skipped over.
export function splitStatements(sql: string): string[] {
  const out: string[] = []
  const n = sql.length
  let i = 0
  let start = 0
  let content = false
  const unterminated = () => new ControlSafeError('CONTROL_SQL_UNTERMINATED')
  const skipTo = (end: string, from: number) => {
    const at = sql.indexOf(end, from)
    if (at === -1) throw unterminated()
    return at + end.length
  }
  while (i < n) {
    const ch = sql[i]
    if (ch === '-' && sql[i + 1] === '-') {
      const at = sql.indexOf('\n', i)
      i = at === -1 ? n : at + 1
    } else if (ch === '/' && sql[i + 1] === '*') {
      let depth = 1
      i += 2
      while (depth > 0) {
        if (i >= n) throw unterminated()
        if (sql[i] === '/' && sql[i + 1] === '*') { depth++; i += 2 }
        else if (sql[i] === '*' && sql[i + 1] === '/') { depth--; i += 2 }
        else i++
      }
    } else if (ch === "'" || ch === '"') {
      // E'..' backslash escapes are not used by this series and are refused.
      if (ch === "'" && /[eE]/.test(sql[i - 1] ?? '') && !/[A-Za-z0-9_]/.test(sql[i - 2] ?? ''))
        throw new ControlSafeError('CONTROL_SQL_UNSUPPORTED')
      content = true
      i = skipTo(ch, i + 1)
    } else if (ch === '$' && !/[A-Za-z0-9_$]/.test(sql[i - 1] ?? '') && /^\$(?:[A-Za-z_]\w*)?\$/.test(sql.slice(i, i + 64))) {
      const tag = /^\$(?:[A-Za-z_]\w*)?\$/.exec(sql.slice(i, i + 64))![0]
      content = true
      i = skipTo(tag, i + tag.length)
    } else if (ch === ';') {
      if (content) out.push(sql.slice(start, i).trim())
      start = ++i
      content = false
    } else {
      if (!/\s/.test(ch)) content = true
      i++
    }
  }
  if (content) out.push(sql.slice(start).trim())
  return out
}

export interface MigrationFile {
  version: number
  filename: string
  sha256: string
  statements: string[]
  plan: Plan
}

export function loadMigrations(dir: string, registered: Record<string, Plan> = REGISTERED): MigrationFile[] {
  const names = readdirSync(dir).filter((name) => name.endsWith('.sql')).sort()
  const files = names.map((filename, index): MigrationFile => {
    const match = /^(\d{3})_[a-z0-9]+(?:_[a-z0-9]+)*\.sql$/.exec(filename)
    if (!match) throw new ControlSafeError('CONTROL_MIGRATION_NAME_INVALID')
    // Contiguous from 001: a gap or a repeated number shows up as a wrong position.
    if (Number(match[1]) !== index + 1) throw new ControlSafeError('CONTROL_MIGRATION_SEQUENCE_INVALID')
    const bytes = readFileSync(join(dir, filename))
    const text = bytes.toString('utf8')
    const plan = registered[filename]
    if (!plan) throw new ControlSafeError('CONTROL_MIGRATION_NOT_REGISTERED', { filename })
    if (sha256(bytes) !== plan.sha256) throw new ControlSafeError('CONTROL_MIGRATION_CHECKSUM_MISMATCH', { filename })
    if (findForbidden(text).length) throw new ControlSafeError('CONTROL_MIGRATION_FORBIDDEN_SQL', { filename })
    const statements = splitStatements(text)
    if (statements.length !== plan.statements) throw new ControlSafeError('CONTROL_MIGRATION_STATEMENTS_MISMATCH', { filename })
    return { version: index + 1, filename, sha256: plan.sha256, statements, plan }
  })
  if (files.length !== Object.keys(registered).length) throw new ControlSafeError('CONTROL_MIGRATION_MISSING')
  return files
}
