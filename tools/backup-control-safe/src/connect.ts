import postgres from 'postgres'
import { ControlConnectionError, parseControlConnection, type ControlConnectionOptions } from '../../../backend/src/backup/connection.ts'
import { ControlSafeError } from './errors.ts'
import type { Profile } from './profile.ts'

// Everything is decided from the strings, before any connection exists.
export function adminConnectionOptions(env: NodeJS.ProcessEnv, profile: Profile): ControlConnectionOptions {
  if (profile.environment === 'production' && env.BACKUP_CONTROL_ALLOW_PRODUCTION !== '1')
    throw new ControlSafeError('CONTROL_PRODUCTION_NOT_ALLOWED')
  const url = env.BACKUP_CONTROL_ADMIN_DATABASE_URL
  const ca = env.BACKUP_CONTROL_TLS_CA_PEM
  if (!url) throw new ControlSafeError('CONTROL_ADMIN_URL_NOT_SET')
  // The administrator connection never falls back to system CAs.
  if (!ca) throw new ControlSafeError('CONTROL_CA_NOT_SET')
  let options: ControlConnectionOptions
  try {
    options = parseControlConnection(url, ca, profile.project_ref)
  } catch (error) {
    throw new ControlSafeError(error instanceof ControlConnectionError ? error.code : 'CONTROL_URL_INVALID')
  }
  if (profile.environment === 'local') {
    // With verify-full against "localhost", a tunnel to a remote server fails the handshake.
    if (options.host !== 'localhost') throw new ControlSafeError('CONTROL_HOST_NOT_FOR_ENVIRONMENT')
  } else {
    // Session-level endpoints only: the direct host or the session pooler, both on 5432.
    const direct = options.host === `db.${profile.project_ref}.supabase.co`
    const pooler = options.host.endsWith('.pooler.supabase.com') && options.username === `postgres.${profile.project_ref}`
    if ((!direct && !pooler) || options.port !== 5432) throw new ControlSafeError('CONTROL_HOST_NOT_FOR_ENVIRONMENT')
    if (!options.password) throw new ControlSafeError('CONTROL_URL_INVALID')
  }
  return options
}

export function connectAdmin(options: ControlConnectionOptions): postgres.Sql {
  return postgres({ ...options, prepare: false, max: 1, connect_timeout: 10, onnotice: () => {} })
}
