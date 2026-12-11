import { join } from 'node:path'
import { readFileSync } from 'node:fs'
import type postgres from 'postgres'
import type { Args } from './args.ts'
import { expectedSettings, operatorDrift, type AuditEvent, type OperatorRow } from './audit.ts'
import { catalogDifference, catalogLines, readSnapshot, ROLES } from './catalog.ts'
import { ControlSafeError } from './errors.ts'
import type { Profile, TargetRecord } from './profile.ts'
import { scramVerifier } from './scram.ts'
import { loadMigrations, OWNER_INHERIT_OFF, OWNER_INHERIT_ON, sha256, splitStatements, type MigrationFile, type Plan } from './sqlplan.ts'

export interface Context {
  sql: postgres.Sql
  args: Args
  profile: Profile
  record: TargetRecord
  paths: { migrations: string; meta: string; catalog: string }
  // Only tests replace the registration of the files.
  registered?: Record<string, Plan>
  // Reviewed commit the write runs from ('local-autotest' in the local test mode).
  commit: string
  // Asks the operator for the typed confirmation code; throws if it is not given.
  confirm: (summary: Record<string, unknown>) => Promise<void>
  password: () => Promise<string>
}

type Tx = postgres.TransactionSql
const LOCK = 'sobae_backup_control_safe'

const one = async <T = Record<string, unknown>>(tx: Tx, query: string, values: unknown[] = []): Promise<T> =>
  (await tx.unsafe(query, values as postgres.ParameterOrJSON<never>[]))[0] as T

const readOnly = <T>(sql: postgres.Sql, fn: (tx: Tx) => Promise<T>) =>
  sql.begin('isolation level repeatable read read only', fn) as Promise<T>

// Every write: one transaction, one runner at a time. A second one is refused, not queued.
const write = <T>(sql: postgres.Sql, fn: (tx: Tx) => Promise<T>) =>
  sql.begin(async (tx) => {
    await tx.unsafe(`set local lock_timeout='15s'`)
    const { locked } = await one<{ locked: boolean }>(tx, 'select pg_try_advisory_xact_lock(hashtext($1)) as locked', [LOCK])
    if (!locked) throw new ControlSafeError('CONTROL_BUSY')
    return fn(tx)
  }) as Promise<T>

interface History {
  version: number
  filename: string
  sha256: string
}

type State =
  | { code: 'UNINITIALIZED' }
  | { code: 'BUSINESS_DATABASE' | 'NOT_AUTH_DATABASE' | 'INCOMPLETE' | 'TARGET_MISMATCH' }
  | { code: 'INITIALIZED'; history: History[] }

// "No row in auth.users" says that an account does not exist only if this session sees every row.
// Row level security that applies to the administrator filters silently, and so does not count even
// when its policy currently shows everything. Nothing is disabled or granted to get around it.
const NOT_VISIBLE = 'CONTROL_AUTH_USERS_NOT_VISIBLE'

async function assertAuthUsersVisible(tx: Tx): Promise<void> {
  const found = await one<{ ok: boolean }>(tx, `select c.relkind in ('r','p') and has_schema_privilege(n.oid,'USAGE')
    and has_column_privilege(c.oid,'id','SELECT') and not row_security_active(c.oid) as ok
    from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='auth' and c.relname='users'`)
  if (!found.ok) throw new ControlSafeError(NOT_VISIBLE)
}

// The only place accounts are counted. With row_security off the server raises an error where it
// would have filtered, so a policy added after the check above cannot turn into "0 rows".
export async function countAuthUsers(tx: Tx, ids: string[]): Promise<number> {
  await tx.unsafe('set local row_security=off')
  let n: number
  try {
    n = (await one<{ n: number }>(tx, 'select count(*)::int as n from auth.users where id=any(string_to_array($1,\',\')::uuid[])', [ids.join(',')])).n
  } catch (error) {
    if ((error as { code?: string }).code === '42501') throw new ControlSafeError(NOT_VISIBLE)
    throw error
  }
  // The rows of this series force row level security, also for their owner.
  await tx.unsafe('set local row_security=on')
  return n
}

// Read only. Decides what the connected database is before anything else looks at it.
async function inspect(tx: Tx, c: Context): Promise<State> {
  const found = await one<Record<string, boolean | number>>(tx, `select
    -- Looked up in the catalog: to_regclass fails without USAGE on the schema.
    exists(select 1 from pg_class c join pg_namespace n on n.oid=c.relnamespace where (n.nspname,c.relname) in
      (('public','organizations'),('sobae_meta','database_state'),('console','migration_history'))) as business,
    exists(select 1 from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='auth' and c.relname='users') as auth,
    exists(select 1 from pg_namespace where nspname='backup_control') as control,
    exists(select 1 from pg_namespace where nspname='backup_control_meta') as meta,
    (select count(*)::int from pg_roles where rolname in (${ROLES.map((r) => `'${r}'`).join(',')})) as roles`)
  if (found.business) return { code: 'BUSINESS_DATABASE' }
  if (!found.auth) return { code: 'NOT_AUTH_DATABASE' }
  // Every command passes here, so none of them reports or changes anything without it.
  await assertAuthUsersVisible(tx)
  if (!found.control && !found.meta && found.roles === 0) return { code: 'UNINITIALIZED' }
  if (!found.control || !found.meta) return { code: 'INCOMPLETE' }
  const tables = await one<{ ok: boolean }>(tx, `select count(*)=2 as ok from pg_class c join pg_namespace n on n.oid=c.relnamespace
    where n.nspname='backup_control_meta' and c.relname in ('identity','history') and c.relkind='r'`)
  if (!tables.ok) return { code: 'INCOMPLETE' }
  const identity = await one<Record<string, string> | undefined>(tx, 'select * from backup_control_meta.identity')
  const history = (await tx.unsafe('select version,filename,sha256 from backup_control_meta.history order by version')) as unknown as History[]
  if (!identity || !history.length) return { code: 'INCOMPLETE' }
  const p = c.profile
  if (identity.purpose !== 'sobae-backup-control' || identity.environment !== p.environment || identity.project_ref !== p.project_ref
    || identity.control_database_id !== p.control_database_id || identity.auth_issuer !== p.auth_issuer
    || identity.anchor_user_id !== c.record.auth_anchor_user_id)
    return { code: 'TARGET_MISMATCH' }
  return { code: 'INITIALIZED', history: [...history] }
}

function pendingFiles(files: MigrationFile[], history: History[]): MigrationFile[] {
  if (history.length > files.length) throw new ControlSafeError('CONTROL_UNKNOWN_APPLIED_VERSION')
  history.forEach((row, i) => {
    if (row.version !== i + 1 || row.filename !== files[i].filename) throw new ControlSafeError('CONTROL_HISTORY_INVALID')
    if (row.sha256 !== files[i].sha256) throw new ControlSafeError('CONTROL_HISTORY_CHECKSUM_MISMATCH', { version: row.version })
  })
  return files.slice(history.length)
}

async function assertCatalog(tx: Tx, c: Context, version: number): Promise<void> {
  const difference = catalogDifference(await catalogLines(tx), readSnapshot(c.paths.catalog, version))
  if (difference.length) throw new ControlSafeError('CONTROL_CATALOG_DRIFT', { count: difference.length, objects: difference.slice(0, 30) })
}

const metaSql = (c: Context) => readFileSync(c.paths.meta, 'utf8')

// Binds what "plan" showed to what init/migrate execute: bytes, target, commit and current state.
function planDigest(c: Context, state: State, pending: MigrationFile[]): string {
  return sha256(JSON.stringify({
    profile: c.profile,
    anchor: c.record.auth_anchor_user_id,
    commit: c.commit,
    state: state.code,
    applied: state.code === 'INITIALIZED' ? state.history.map((h) => h.sha256) : [],
    meta: state.code === 'UNINITIALIZED' ? sha256(metaSql(c)) : null,
    pending: pending.map((f) => [f.filename, f.sha256, f.statements.length, f.plan.elevateOwnerAfter ?? null]),
  }))
}

function targetOk(state: State): asserts state is Extract<State, { code: 'UNINITIALIZED' | 'INITIALIZED' }> {
  if (state.code !== 'UNINITIALIZED' && state.code !== 'INITIALIZED') throw new ControlSafeError(`CONTROL_${state.code}`)
}

function initialized(state: State): asserts state is Extract<State, { code: 'INITIALIZED' }> {
  targetOk(state)
  if (state.code !== 'INITIALIZED') throw new ControlSafeError('CONTROL_NOT_INITIALIZED')
}

async function assertUninitializedTarget(tx: Tx, c: Context): Promise<void> {
  const server = await one<{ ok: boolean }>(tx, `select current_setting('server_version_num')::int / 10000 = 17 as ok`)
  if (!server.ok) throw new ControlSafeError('CONTROL_SERVER_VERSION_UNSUPPORTED')
  const admin = await one<{ ok: boolean }>(tx, `select (rolsuper or (rolcreaterole and has_database_privilege(current_database(),'CREATE')))
    and (select count(*)=3 from pg_roles where rolname in ('anon','authenticated','service_role')) as ok from pg_roles where rolname=current_user`)
  if (!admin.ok) throw new ControlSafeError('CONTROL_ADMIN_ROLE_UNSUPPORTED')
  if (!(await countAuthUsers(tx, [c.record.auth_anchor_user_id]))) throw new ControlSafeError('CONTROL_ANCHOR_USER_NOT_FOUND')
}

export async function applyFile(tx: Tx, c: Pick<Context, 'commit'>, file: MigrationFile): Promise<void> {
  for (const [index, statement] of file.statements.entries()) {
    await tx.unsafe(statement)
    if (file.plan.elevateOwnerAfter === index + 1) await tx.unsafe(OWNER_INHERIT_ON)
  }
  if (file.plan.elevateOwnerAfter) await tx.unsafe(OWNER_INHERIT_OFF)
  await tx.unsafe('insert into backup_control_meta.history(version,filename,sha256,source_commit) values ($1,$2,$3,$4)',
    [file.version, file.filename, file.sha256, c.commit])
}

// Rows are read and the admin procedures run as the owner role; the setting ends with the transaction.
async function asOwner<T>(tx: Tx, fn: () => Promise<T>): Promise<T> {
  await tx.unsafe('set local role sobae_backup_control_owner')
  const result = await fn()
  await tx.unsafe('reset role')
  return result
}

async function settings(tx: Tx) {
  const value = await asOwner(tx, async () => ({
    binding: await one<Record<string, unknown> | undefined>(tx, 'select project_ref,database_id::text,package_id,package_sha256,capture_enabled from backup_control.binding'),
    rows: [...(await tx.unsafe('select user_id::text,enabled,capabilities from backup_control.operators'))] as unknown as OperatorRow[],
    events: [...(await tx.unsafe('select action,target_user::text,details from backup_control.admin_events order by id'))] as unknown as AuditEvent[],
  }))
  const expected = expectedSettings(value.events)
  const drift = operatorDrift(expected, value.rows)
  // Asked as the administrator: the owner role has no access to auth.users.
  const removed = drift.missing.length ? await countAuthUsers(tx, drift.missing) : 0
  return {
    binding: value.binding,
    operators: value.rows.filter((row) => row.enabled).length,
    credentialSet: value.events.some((event) => event.action === 'set_runtime_credential'),
    expected,
    drift: { unaudited: drift.unaudited, changed: drift.changed, removed },
    hasRows: value.rows.length > 0,
  }
}

// Configuration is checked separately from structure: the catalog ignores rows, this ignores structure.
function assertSettings(c: Context, value: Awaited<ReturnType<typeof settings>>): void {
  const b = value.binding
  if (!b) {
    // Rows or history of an earlier registration without a binding: never a fresh database.
    if (value.hasRows || value.expected.bootstrapped || value.expected.broken) throw new ControlSafeError('CONTROL_BINDING_SETTINGS_DRIFT')
    return
  }
  const source = c.profile.source
  if (b.project_ref !== c.profile.project_ref || b.database_id !== source.database_id || b.package_id !== source.package_id
    || b.package_sha256 !== source.package_sha256)
    throw new ControlSafeError('CONTROL_BINDING_SETTINGS_DRIFT')
  if (b.capture_enabled && !c.profile.capture_allowed) throw new ControlSafeError('CONTROL_CAPTURE_NOT_ALLOWED_HERE')
  if (value.expected.broken || !value.expected.bootstrapped) throw new ControlSafeError('CONTROL_AUDIT_HISTORY_BROKEN')
  const { unaudited, changed, removed } = value.drift
  if (unaudited || changed || removed) throw new ControlSafeError('CONTROL_OPERATOR_STATE_DRIFT', { unaudited, changed, removed })
  if (b.capture_enabled !== value.expected.capture) throw new ControlSafeError('CONTROL_CAPTURE_STATE_DRIFT')
}

// For status, which reports a difference instead of stopping.
function settingsDrift(c: Context, value: Awaited<ReturnType<typeof settings>>): string | null {
  try {
    assertSettings(c, value)
    return null
  } catch (error) {
    if (error instanceof ControlSafeError) return error.code
    throw error
  }
}

async function plan(c: Context) {
  const files = loadMigrations(c.paths.migrations, c.registered)
  return readOnly(c.sql, async (tx) => {
    const state = await inspect(tx, c)
    targetOk(state)
    if (state.code === 'UNINITIALIZED') await assertUninitializedTarget(tx, c)
    const pending = state.code === 'INITIALIZED' ? pendingFiles(files, state.history) : files
    return {
      state: state.code,
      next: state.code === 'UNINITIALIZED' ? 'init' : pending.length ? 'migrate' : 'none',
      pending: pending.map((f) => ({ filename: f.filename, sha256: f.sha256, statements: f.statements.length })),
      commit: c.commit,
      plan: planDigest(c, state, pending),
    }
  })
}

async function status(c: Context) {
  return readOnly(c.sql, async (tx) => {
    const state = await inspect(tx, c)
    if (state.code !== 'INITIALIZED') return { state: state.code }
    const files = loadMigrations(c.paths.migrations, c.registered)
    const pending = pendingFiles(files, state.history)
    const version = state.history.length
    const difference = catalogDifference(await catalogLines(tx), readSnapshot(c.paths.catalog, version))
    const value = difference.length ? undefined : await settings(tx)
    return {
      state: state.code,
      version,
      pending: pending.length,
      catalog_drift: difference.length,
      bootstrapped: value ? Boolean(value.binding) : null,
      capture_enabled: value?.binding ? value.binding.capture_enabled : null,
      enabled_operators: value?.operators ?? null,
      runtime_credential_set: value?.credentialSet ?? null,
      settings_drift: value ? settingsDrift(c, value) : 'not_checked',
    }
  })
}

async function verify(c: Context) {
  const files = loadMigrations(c.paths.migrations, c.registered)
  return readOnly(c.sql, async (tx) => {
    const state = await inspect(tx, c)
    initialized(state)
    const pending = pendingFiles(files, state.history)
    if (pending.length) throw new ControlSafeError('CONTROL_PENDING_MIGRATIONS', { count: pending.length })
    await assertCatalog(tx, c, state.history.length)
    const value = await settings(tx)
    assertSettings(c, value)
    if (!value.binding || !value.credentialSet) throw new ControlSafeError('CONTROL_NOT_BOOTSTRAPPED')
    return {
      version: state.history.length,
      catalog: 'match',
      binding: 'match',
      capture_enabled: value.binding.capture_enabled,
      enabled_operators: value.operators,
    }
  })
}

async function apply(c: Context) {
  const files = loadMigrations(c.paths.migrations, c.registered)
  const expected = async (tx: Tx) => {
    const state = await inspect(tx, c)
    targetOk(state)
    if (c.args.command === 'init' && state.code !== 'UNINITIALIZED') throw new ControlSafeError('CONTROL_ALREADY_INITIALIZED')
    if (c.args.command === 'migrate') initialized(state)
    if (state.code === 'UNINITIALIZED') await assertUninitializedTarget(tx, c)
    const pending = state.code === 'INITIALIZED' ? pendingFiles(files, state.history) : files
    if (!pending.length) throw new ControlSafeError('CONTROL_NOTHING_PENDING')
    if (planDigest(c, state, pending) !== c.args.plan) throw new ControlSafeError('CONTROL_PLAN_CHANGED')
    return { state, pending }
  }
  // Checked once before asking, and again under the lock.
  const preview = await readOnly(c.sql, expected)
  await c.confirm({ command: c.args.command, pending: preview.pending.map((f) => f.filename) })
  return write(c.sql, async (tx) => {
    const { state, pending } = await expected(tx)
    if (state.code === 'UNINITIALIZED') {
      for (const statement of splitStatements(metaSql(c))) await tx.unsafe(statement)
      await tx.unsafe(`insert into backup_control_meta.identity(purpose,environment,project_ref,control_database_id,auth_issuer,anchor_user_id,meta_sha256,initialized_commit)
        values ('sobae-backup-control',$1,$2,$3::uuid,$4,$5::uuid,$6,$7)`,
      [c.profile.environment, c.profile.project_ref, c.profile.control_database_id, c.profile.auth_issuer,
        c.record.auth_anchor_user_id, sha256(metaSql(c)), c.commit])
    } else {
      await assertCatalog(tx, c, state.history.length)
      await tx.unsafe('set local search_path="$user",public')
    }
    for (const file of pending) await applyFile(tx, c, file)
    // Compared before COMMIT: anything the platform did differently rolls the whole step back.
    const version = pending[pending.length - 1].version
    await assertCatalog(tx, c, version)
    return { applied: pending.length, version, catalog: 'match' }
  })
}

// Shared by the commands that change settings: same target, no pending file, no drift.
async function change<T>(c: Context, summary: Record<string, unknown>, fn: (tx: Tx) => Promise<T>): Promise<T> {
  const files = loadMigrations(c.paths.migrations, c.registered)
  const bootstrapping = c.args.command === 'bootstrap'
  const check = async (tx: Tx) => {
    const state = await inspect(tx, c)
    initialized(state)
    if (pendingFiles(files, state.history).length) throw new ControlSafeError('CONTROL_PENDING_MIGRATIONS')
    await assertCatalog(tx, c, state.history.length)
    const value = await settings(tx)
    assertSettings(c, value)
    if (bootstrapping && value.binding) throw new ControlSafeError('CONTROL_ALREADY_BOOTSTRAPPED')
    if (!bootstrapping && !value.binding) throw new ControlSafeError('CONTROL_NOT_BOOTSTRAPPED')
  }
  await readOnly(c.sql, check)
  await c.confirm({ command: c.args.command, ...summary })
  return write(c.sql, async (tx) => {
    await check(tx)
    return fn(tx)
  })
}

// The verifier is built from [A-Za-z0-9+/=$:-] only, so it can be placed in the statement.
async function setRuntimeCredential(tx: Tx, c: Context, verifier: string): Promise<void> {
  if (!/^SCRAM-SHA-256\$\d+:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/.test(verifier))
    throw new ControlSafeError('CONTROL_UNEXPECTED')
  await tx.unsafe(`alter role sobae_backup_control_executor password '${verifier}'`)
  await asOwner(tx, () => tx.unsafe('call backup_control.proc_admin_record_runtime_credential($1)', [c.profile.project_ref]))
}

async function bootstrap(c: Context) {
  const { operatorUserId, capabilities } = c.args
  // Read before the confirmation and before any lock.
  const verifier = scramVerifier(await c.password())
  return change(c, { operator_user_id: operatorUserId, capabilities, capture_enabled: false }, async (tx) => {
    const s = c.profile.source
    await asOwner(tx, () => tx.unsafe('call backup_control.proc_admin_bootstrap($1,$2::uuid,$3,$4,$5::uuid,$6::text[])',
      [c.profile.project_ref, s.database_id, s.package_id, s.package_sha256, operatorUserId!, capabilities!]))
    await setRuntimeCredential(tx, c, verifier)
    return { bootstrapped: true, capture_enabled: false, runtime_credential_set: true }
  })
}

async function setRuntimePassword(c: Context) {
  const verifier = scramVerifier(await c.password())
  return change(c, { role: 'sobae_backup_control_executor' }, async (tx) => {
    await setRuntimeCredential(tx, c, verifier)
    return { runtime_credential_set: true }
  })
}

async function setOperator(c: Context) {
  const { operatorUserId, capabilities, disable } = c.args
  return change(c, { operator_user_id: operatorUserId, enabled: !disable, capabilities }, async (tx) => {
    const row = await asOwner(tx, async () => {
      // Disabling without --capabilities keeps the registered ones.
      let list = capabilities!
      if (disable && !list.length) {
        const current = await one<{ capabilities: string[] } | undefined>(tx, 'select capabilities from backup_control.operators where user_id=$1::uuid', [operatorUserId])
        if (!current) throw new ControlSafeError('CONTROL_OPERATOR_NOT_FOUND')
        list = current.capabilities
      }
      return one<{ p_changed: boolean }>(tx, 'call backup_control.proc_admin_set_operator($1,$2::uuid,$3,$4::text[],null)',
        [c.profile.project_ref, operatorUserId, !disable, list])
    })
    return { changed: row.p_changed }
  })
}

async function setCapture(c: Context) {
  const enabled = c.args.capture!
  if (enabled && !c.profile.capture_allowed) throw new ControlSafeError('CONTROL_CAPTURE_NOT_ALLOWED_HERE')
  return change(c, { capture_enabled: enabled }, async (tx) => {
    const row = await asOwner(tx, () => one<{ p_changed: boolean }>(tx, 'call backup_control.proc_admin_set_capture($1,$2,null)', [c.profile.project_ref, enabled]))
    return { changed: row.p_changed, capture_enabled: enabled }
  })
}

export const HANDLERS: Record<Args['command'], (c: Context) => Promise<Record<string, unknown>>> = {
  status, plan, verify, init: apply, migrate: apply, bootstrap,
  'set-operator': setOperator, 'set-capture': setCapture, 'set-runtime-password': setRuntimePassword,
}

export const defaultPaths = (toolDir: string) => ({
  migrations: join(toolDir, '..', '..', 'sql', 'backup-control', 'migrations'),
  meta: join(toolDir, 'sql', 'meta.sql'),
  catalog: join(toolDir, 'catalog'),
})
