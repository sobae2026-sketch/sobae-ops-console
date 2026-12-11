// Runs the real CLI against a disposable PostgreSQL 17.6 over verified TLS, as a non-superuser
// administrator. Synthetic data only.
//   node tests/db.integration.mjs --run-local-docker <new directory>      (BACKUP_TEST_OPENSSL)
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { cp, mkdir, readFile, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { dockerBaseline, preparePlatform, startLocalPostgres } from './local-pg.mjs'

if (process.argv.length !== 4 || process.argv[2] !== '--run-local-docker') {
  console.error('EXPLICIT_LOCAL_DOCKER_FLAG_AND_NEW_OUTPUT_REQUIRED')
  process.exit(2)
}
const TOOL = fileURLToPath(new URL('..', import.meta.url))
const out = resolve(process.argv[3])
await mkdir(out)

const OPERATOR = '11111111-1111-4111-8111-111111111111'
const VIEWER = '33333333-3333-4333-8333-333333333333'
const SECOND = '22222222-2222-4222-8222-222222222222'
const RUNTIME_PASSWORD = 'Runtime-Synthetic-Password-01'
const NEXT_PASSWORD = 'Runtime-Synthetic-Password-02'

const targets = JSON.parse(await readFile(join(TOOL, 'targets.json'), 'utf8'))
const record = (environment, anchor) => ({
  environment, project_ref: targets[environment].project_ref, auth_issuer: `https://${targets[environment].project_ref}.supabase.co/auth/v1`,
  auth_anchor_user_id: anchor, source: 'supabase-dashboard', confirmed_by: 'synthetic', confirmed_at: '2026-12-10',
})
const recordFile = async (name, environment, anchor = OPERATOR) => {
  const file = join(out, name + '.json')
  await writeFile(file, JSON.stringify(record(environment, anchor)))
  return file
}
const localRecord = await recordFile('record-local', 'local')
const otherAnchor = await recordFile('record-other-anchor', 'local', randomUUID())

const before = dockerBaseline()
const results = []
let pg, root, admin, fatal = null, cleanup = true
const outputs = []

const adminUrl = (database = 'postgres', host = 'localhost') =>
  `postgresql://platform_admin:${pg.password}@${host}:${pg.port}/${database}?sslmode=verify-full`
const baseEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(PG|BACKUP_CONTROL_|DATABASE_|NODE_TLS|NODE_OPTIONS)/i.test(k)))

// Runs the CLI exactly as the operator does. Every output is checked for secrets.
function cli(args, { env = {}, database = 'postgres', environment = 'local', targetRecord = localRecord } = {}) {
  const childEnv = {
    ...baseEnv,
    BACKUP_CONTROL_ADMIN_DATABASE_URL: adminUrl(database),
    BACKUP_CONTROL_TLS_CA_PEM: pg.certificates.server.ca,
    BACKUP_CONTROL_LOCAL_AUTOTEST: '1',
    BACKUP_CONTROL_LOCAL_AUTOTEST_PASSWORD: RUNTIME_PASSWORD,
    ...env,
  }
  const [command, ...rest] = args
  return new Promise((done) => {
    const child = spawn(process.execPath, ['--import', 'tsx', 'src/cli.ts', command, '--environment=' + environment, '--target-record=' + targetRecord, ...rest],
      { cwd: TOOL, env: childEnv, windowsHide: true })
    let text = ''
    child.stdout.on('data', (d) => (text += d))
    child.stderr.on('data', (d) => (text += d))
    child.on('close', (exit) => {
      outputs.push(text)
      for (const secret of [pg.password, RUNTIME_PASSWORD, NEXT_PASSWORD, 'SCRAM-SHA-256', 'postgresql://', 'BEGIN CERTIFICATE'])
        assert.ok(!text.includes(secret), 'SECRET_IN_OUTPUT')
      const last = text.trim().split('\n').pop()
      let value
      try { value = JSON.parse(last) } catch { value = { ok: false, code: 'TEST_NO_JSON', raw: text.slice(0, 300) } }
      assert.equal(exit === 0, value.ok === true, 'EXIT_CODE_AND_RESULT_DIFFER')
      done(value)
    })
  })
}
const ok = async (args, options) => {
  const value = await cli(args, options)
  assert.equal(value.ok, true, `${args[0]}: ${JSON.stringify(value)}`)
  return value
}
const refused = async (args, code, options) => {
  const value = await cli(args, options)
  assert.equal(value.code, code, `${args[0]}: ${JSON.stringify(value)}`)
  return value
}
const nothingCreated = async (sql = root) => {
  const [row] = await sql.unsafe(`select (select count(*) from pg_roles where rolname like 'sobae_backup_control_%')::int roles,
    (select count(*) from pg_namespace where nspname like 'backup_control%')::int schemas`)
  assert.deepEqual({ ...row }, { roles: 0, schemas: 0 })
}
const rows = async (query, values = []) => [...(await root.unsafe(query, values))].map((r) => ({ ...r }))
const passwordHash = async () => (await rows(`select rolpassword from pg_authid where rolname='sobae_backup_control_executor'`))[0].rolpassword
const plan = async (options) => (await ok(['plan'], options)).plan
const bootstrapArgs = ['bootstrap', '--operator-user-id=' + OPERATOR, '--capabilities=view,devices,capture']
// A drift is applied as superuser, must be refused by verify and by a settings change, then undone.
const drift = (apply, undo, expectedObject) => async () => {
  await root.unsafe(apply)
  try {
    const value = await refused(['verify'], 'CONTROL_CATALOG_DRIFT')
    assert.ok(value.objects.some((o) => o.includes(expectedObject)), JSON.stringify(value.objects))
    await refused(['set-capture', '--capture=enabled'], 'CONTROL_CATALOG_DRIFT')
    assert.ok((await ok(['status'])).catalog_drift > 0)
  } finally {
    await root.unsafe(undo)
  }
  await ok(['verify'])
}

const { tsImport } = await import(pathToFileURL(join(TOOL, 'node_modules', 'tsx', 'dist', 'esm', 'api', 'index.mjs')).href)
const fromSource = (...path) => tsImport(pathToFileURL(join(TOOL, ...path)).href, import.meta.url)

const cases = []
const scenario = (name, run) => cases.push({ name, run })

scenario('uninitialized_is_reported_by_status_without_creating_anything', async () => {
  assert.equal((await ok(['status'])).state, 'UNINITIALIZED')
  await nothingCreated()
})
scenario('plan_is_read_only_and_lists_both_files', async () => {
  const value = await ok(['plan'])
  assert.equal(value.next, 'init')
  assert.deepEqual(value.pending.map((p) => p.filename), ['001_control_plane.sql', '002_operations_roles.sql'])
  assert.equal(value.pending[0].sha256, 'b8409adbbd8f30f7261fefb382bef593f6b4742a5eeffc67dc4ff19404fba255')
  assert.match(value.plan, /^[0-9a-f]{64}$/)
  await nothingCreated()
})
scenario('verify_and_bootstrap_refuse_uninitialized', async () => {
  await refused(['verify'], 'CONTROL_NOT_INITIALIZED')
  await refused(bootstrapArgs, 'CONTROL_NOT_INITIALIZED')
  await nothingCreated()
})
scenario('001_alone_fails_for_a_non_superuser_without_the_registered_plan', async () => {
  const sql = await readFile(join(TOOL, '..', '..', 'sql', 'backup-control', 'migrations', '001_control_plane.sql'), 'utf8')
  await assert.rejects(admin.begin((tx) => tx.unsafe(sql)), (e) => e.code === '42501')
  await nothingCreated()
})
scenario('tls_wrong_ca_rejected', async () => {
  await refused(['status'], 'CONTROL_TLS_REJECTED', { env: { BACKUP_CONTROL_TLS_CA_PEM: pg.certificates.otherCa.ca } })
})
scenario('tls_certificate_for_another_name_rejected', async () => {
  await pg.useCertificate(pg.certificates.wrongName)
  try {
    await refused(['status'], 'CONTROL_TLS_REJECTED', { env: { BACKUP_CONTROL_TLS_CA_PEM: pg.certificates.wrongName.ca } })
  } finally {
    await pg.useCertificate(pg.certificates.server)
  }
  await ok(['status'])
})
scenario('tls_not_weakened_by_environment', async () => {
  await refused(['status'], 'CONTROL_TLS_REJECTED', {
    env: { BACKUP_CONTROL_TLS_CA_PEM: pg.certificates.otherCa.ca, NODE_TLS_REJECT_UNAUTHORIZED: '0', PGSSLMODE: 'disable' },
  })
})
scenario('ip_host_list_override_and_missing_ca_rejected_before_connecting', async () => {
  const url = (value) => ({ env: { BACKUP_CONTROL_ADMIN_DATABASE_URL: value } })
  await refused(['status'], 'CONTROL_HOST_UNSUPPORTED', url(adminUrl('postgres', '127.0.0.1')))
  await refused(['status'], 'CONTROL_URL_INVALID', url(adminUrl('postgres', '[::1]')))
  await refused(['status'], 'CONTROL_URL_INVALID', url(adminUrl('postgres', 'localhost,localhost')))
  await refused(['status'], 'CONTROL_URL_INVALID', url(adminUrl() + '&host=other.invalid'))
  await refused(['status'], 'CONTROL_CA_NOT_SET', { env: { BACKUP_CONTROL_TLS_CA_PEM: '' } })
  await refused(['status'], 'CONTROL_ADMIN_URL_NOT_SET', { env: { BACKUP_CONTROL_ADMIN_DATABASE_URL: '' } })
})
scenario('staging_and_production_never_accept_the_local_endpoint', async () => {
  const staging = await recordFile('record-staging', 'staging')
  const production = await recordFile('record-production', 'production')
  await refused(['status'], 'CONTROL_HOST_NOT_FOR_ENVIRONMENT', { environment: 'staging', targetRecord: staging })
  await refused(['status'], 'CONTROL_PRODUCTION_NOT_ALLOWED', { environment: 'production', targetRecord: production })
  await refused(['status'], 'CONTROL_TARGET_RECORD_MISMATCH', { targetRecord: staging })
})
scenario('autotest_variable_does_not_skip_the_guards_outside_local', async () => {
  const staging = await recordFile('record-staging-2', 'staging')
  const url = `postgresql://postgres:x@db.${targets.staging.project_ref}.supabase.co:5432/postgres?sslmode=verify-full`
  await refused(['init', '--plan=' + 'a'.repeat(64)], 'CONTROL_ARGUMENT_REQUIRED', {
    environment: 'staging', targetRecord: staging, env: { BACKUP_CONTROL_ADMIN_DATABASE_URL: url },
  })
})
scenario('anchor_user_of_another_auth_project_rejected', async () => {
  await refused(['plan'], 'CONTROL_ANCHOR_USER_NOT_FOUND', { targetRecord: otherAnchor })
  await nothingCreated()
})
// "No row in auth.users" means "no such account" only if this role sees every row. Each shape below
// is applied by the superuser; the administrator is never given more to get around it.
const NOT_VISIBLE = 'CONTROL_AUTH_USERS_NOT_VISIBLE'
const rls = (using) => `alter role platform_admin nobypassrls; alter table auth.users enable row level security;
  create policy test_visibility on auth.users for select to platform_admin using (${using})`
const NO_RLS = 'drop policy if exists test_visibility on auth.users; alter table auth.users disable row level security; alter role platform_admin bypassrls'
const HIDING = {
  only_the_anchor_visible: [rls(`id='${OPERATOR}'::uuid`), NO_RLS],
  every_row_hidden: [rls('false'), NO_RLS],
  // A policy that shows everything today still proves nothing.
  policy_showing_everything: [rls('true'), NO_RLS],
  rls_without_a_policy: ['alter role platform_admin nobypassrls; alter table auth.users enable row level security', NO_RLS],
  no_select_privilege: ['revoke select on auth.users from platform_admin', 'grant select on auth.users to platform_admin'],
  no_schema_usage: ['revoke usage on schema auth from platform_admin', 'grant usage on schema auth to platform_admin'],
}
const hidden = async ([apply, undo], run) => {
  await root.unsafe(apply)
  try {
    await run()
  } finally {
    await root.unsafe(undo)
  }
}
for (const [name, shape] of Object.entries(HIDING))
  scenario('before_init_' + name + '_is_refused_without_writing', () => hidden(shape, async () => {
    await refused(['status'], NOT_VISIBLE)
    await refused(['plan'], NOT_VISIBLE)
    await refused(['init', '--plan=' + 'a'.repeat(64)], NOT_VISIBLE)
    await refused(bootstrapArgs, NOT_VISIBLE)
    await nothingCreated()
  }))
// As on a platform whose administrator bypasses RLS: enabled RLS alone is no reason to stop.
scenario('before_init_rls_with_a_bypassing_administrator_is_accepted', () => hidden(
  ['alter table auth.users enable row level security', 'alter table auth.users disable row level security'],
  async () => assert.equal((await ok(['plan'])).next, 'init')))

scenario('business_database_rejected', async () => {
  for (const [create, drop] of [
    ['create table public.organizations(id int)', 'drop table public.organizations'],
    ['create schema sobae_meta; create table sobae_meta.database_state(id int)', 'drop schema sobae_meta cascade'],
    ['create schema console; create table console.migration_history(id int)', 'drop schema console cascade'],
  ]) {
    await root.unsafe(create)
    try {
      assert.equal((await ok(['status'])).state, 'BUSINESS_DATABASE')
      await refused(['plan'], 'CONTROL_BUSINESS_DATABASE')
      await refused(['init', '--plan=' + 'a'.repeat(64)], 'CONTROL_BUSINESS_DATABASE')
    } finally {
      await root.unsafe(drop)
    }
  }
  await nothingCreated()
})
scenario('database_without_auth_users_rejected', async () => {
  await root.unsafe('create database plain_db')
  await refused(['plan'], 'CONTROL_NOT_AUTH_DATABASE', { database: 'plain_db' })
})
scenario('init_rejects_a_plan_that_does_not_match', async () => {
  await refused(['init', '--plan=' + 'a'.repeat(64)], 'CONTROL_PLAN_CHANGED')
  await nothingCreated()
})
scenario('failure_in_the_middle_of_init_leaves_nothing', async () => {
  await root.unsafe(`create function public.test_break() returns event_trigger language plpgsql as $$
    begin if current_query() like '%proc_admin_set_capture%' then raise exception 'synthetic'; end if; end $$;
    create event trigger test_break on ddl_command_end when tag in ('CREATE PROCEDURE') execute function public.test_break()`)
  try {
    await refused(['init', '--plan=' + (await plan())], 'CONTROL_DATABASE_ERROR')
    await nothingCreated()
  } finally {
    await root.unsafe('drop event trigger test_break; drop function public.test_break()')
  }
})
scenario('platform_difference_found_before_commit_rolls_back', async () => {
  // A grant the files do not revoke explicitly, as an unexpected platform default would be.
  await root.unsafe('create role platform_extra; alter default privileges for role platform_admin grant select on tables to platform_extra')
  try {
    await refused(['init', '--plan=' + (await plan())], 'CONTROL_CATALOG_DRIFT')
  } finally {
    await root.unsafe('alter default privileges for role platform_admin revoke select on tables from platform_extra; drop role platform_extra')
  }
  await nothingCreated()
})
scenario('init_while_another_runner_holds_the_lock_is_refused', async () => {
  const digest = await plan()
  await root.begin(async (tx) => {
    await tx.unsafe(`select pg_advisory_xact_lock(hashtext('sobae_backup_control_safe'))`)
    await refused(['init', '--plan=' + digest], 'CONTROL_BUSY')
  })
  await nothingCreated()
})
scenario('concurrent_init_applies_exactly_once', async () => {
  const digest = await plan()
  const both = await Promise.all([cli(['init', '--plan=' + digest]), cli(['init', '--plan=' + digest])])
  assert.equal(both.filter((v) => v.ok).length, 1, JSON.stringify(both))
  assert.ok(['CONTROL_BUSY', 'CONTROL_ALREADY_INITIALIZED', 'CONTROL_PLAN_CHANGED'].includes(both.find((v) => !v.ok).code), JSON.stringify(both))
  assert.deepEqual((await rows('select version from backup_control_meta.history order by 1')).map((r) => r.version), [1, 2])
  assert.equal((await rows(`select pg_has_role('platform_admin','sobae_backup_control_owner','USAGE') inherits`))[0].inherits, false)
})
scenario('after_init_plan_is_empty_and_repeats_are_refused', async () => {
  const value = await ok(['plan'])
  assert.equal(value.next, 'none')
  await refused(['init', '--plan=' + value.plan], 'CONTROL_ALREADY_INITIALIZED')
  await refused(['migrate', '--plan=' + value.plan], 'CONTROL_NOTHING_PENDING')
  await refused(['verify'], 'CONTROL_NOT_BOOTSTRAPPED')
  await refused(['set-capture', '--capture=enabled'], 'CONTROL_NOT_BOOTSTRAPPED')
  await refused(['set-runtime-password'], 'CONTROL_NOT_BOOTSTRAPPED')
  assert.equal(await passwordHash(), null)
})
scenario('bootstrap_with_unknown_user_or_weak_password_changes_nothing', async () => {
  await refused(['bootstrap', '--operator-user-id=' + randomUUID(), '--capabilities=view'], 'CONTROL_OPERATOR_NOT_FOUND')
  await refused(bootstrapArgs, 'CONTROL_PASSWORD_POLICY', { env: { BACKUP_CONTROL_LOCAL_AUTOTEST_PASSWORD: 'short' } })
  assert.equal((await rows('select count(*)::int n from backup_control.binding'))[0].n, 0)
  assert.equal(await passwordHash(), null)
})
scenario('concurrent_bootstrap_registers_exactly_once', async () => {
  const both = await Promise.all([cli(bootstrapArgs), cli(bootstrapArgs)])
  assert.equal(both.filter((v) => v.ok).length, 1, JSON.stringify(both))
  assert.ok(['CONTROL_BUSY', 'CONTROL_ALREADY_BOOTSTRAPPED'].includes(both.find((v) => !v.ok).code), JSON.stringify(both))
  assert.deepEqual(await rows('select action,count(*)::int n from backup_control.admin_events group by 1 order by 1'),
    [{ action: 'bootstrap', n: 1 }, { action: 'set_runtime_credential', n: 1 }])
  assert.deepEqual(await rows('select capture_enabled from backup_control.binding'), [{ capture_enabled: false }])
})
scenario('bootstrap_again_overwrites_nothing', async () => {
  const hash = await passwordHash()
  await refused(['bootstrap', '--operator-user-id=' + VIEWER, '--capabilities=view'], 'CONTROL_ALREADY_BOOTSTRAPPED',
    { env: { BACKUP_CONTROL_LOCAL_AUTOTEST_PASSWORD: NEXT_PASSWORD } })
  assert.equal(await passwordHash(), hash)
  assert.equal((await rows('select count(*)::int n from backup_control.operators'))[0].n, 1)
})
scenario('status_and_verify_succeed', async () => {
  const status = await ok(['status'])
  assert.deepEqual([status.state, status.version, status.pending, status.catalog_drift, status.capture_enabled, status.runtime_credential_set],
    ['INITIALIZED', 2, 0, 0, false, true])
  const verified = await ok(['verify'])
  assert.deepEqual([verified.catalog, verified.binding, verified.enabled_operators], ['match', 'match', 1])
})
const runtime = (password) => pg.connect('sobae_backup_control_executor', password)
scenario('runtime_login_works_with_the_backend_connection_settings', async () => {
  process.env.SUPABASE_URL = 'https://isolated-backup-test.supabase.co'
  process.env.BACKUP_CONTROL_PROJECT_REF = 'isolated-backup-test'
  process.env.BACKUP_CONTROL_DATABASE_URL = `postgresql://sobae_backup_control_executor:${RUNTIME_PASSWORD}@localhost:${pg.port}/postgres?sslmode=verify-full`
  process.env.BACKUP_CONTROL_TLS_CA_PEM = pg.certificates.server.ca
  const { parseControlConfiguration } = await fromSource('..', '..', 'backend', 'src', 'backup', 'control.ts')
  const config = parseControlConfiguration(process.env)
  const { default: postgres } = await import(pathToFileURL(join(TOOL, 'node_modules', 'postgres', 'src', 'index.js')).href)
  const sql = postgres({ ...config.connection, prepare: false, max: 1, onnotice: () => {} })
  try {
    const [row] = await sql.unsafe('select session_user u, ssl from pg_stat_ssl, (select 1) x where pid=pg_backend_pid()')
    assert.deepEqual({ ...row }, { u: 'sobae_backup_control_executor', ssl: true })
    const [view] = await sql.unsafe('select backup_control.fn_overview($1,$2::uuid) r', ['isolated-backup-test', OPERATOR])
    assert.equal(view.r.capture_enabled, false)
  } finally {
    await sql.end({ timeout: 5 })
  }
})
scenario('wrong_runtime_password_rejected', async () => {
  await assert.rejects(runtime('Wrong-Synthetic-Password-000').unsafe('select 1'), (e) => e.code === '28P01')
})
scenario('runtime_has_no_direct_or_administrative_access', async () => {
  const sql = runtime(RUNTIME_PASSWORD)
  for (const query of [
    'select * from backup_control.operators',
    'select * from backup_control.admin_events',
    `update backup_control.binding set capture_enabled=true`,
    'delete from backup_control.operators',
    'set role sobae_backup_control_owner',
    `call backup_control.proc_admin_set_capture('isolated-backup-test',true,null)`,
    `call backup_control.proc_admin_set_operator('isolated-backup-test','${VIEWER}',true,array['view'],null)`,
    'create table public.runtime_probe(id int)',
    'create schema runtime_probe',
    'select * from backup_control_meta.identity',
  ]) await assert.rejects(sql.unsafe(query), (e) => e.code === '42501', query)
})
scenario('other_target_record_is_a_mismatch', async () => {
  await refused(['verify'], 'CONTROL_TARGET_MISMATCH', { targetRecord: otherAnchor })
  await refused(['set-capture', '--capture=enabled'], 'CONTROL_TARGET_MISMATCH', { targetRecord: otherAnchor })
})
scenario('operator_changes_are_explicit_idempotent_and_audited', async () => {
  const args = ['set-operator', '--operator-user-id=' + VIEWER, '--capabilities=view']
  assert.equal((await ok(args)).changed, true)
  assert.equal((await ok(args)).changed, false)
  assert.equal((await ok(['set-operator', '--operator-user-id=' + VIEWER, '--disable'])).changed, true)
  assert.deepEqual(await rows('select enabled,capabilities from backup_control.operators where user_id=$1', [VIEWER]), [{ enabled: false, capabilities: ['view'] }])
  assert.equal((await rows(`select count(*)::int n from backup_control.admin_events where action='set_operator' and target_user=$1`, [VIEWER]))[0].n, 2)
  await refused(['set-operator', '--operator-user-id=' + randomUUID(), '--capabilities=view'], 'CONTROL_OPERATOR_NOT_FOUND')
  await refused(['set-operator', '--operator-user-id=' + randomUUID(), '--disable'], 'CONTROL_OPERATOR_NOT_FOUND')
})
scenario('capture_switch_is_audited', async () => {
  assert.equal((await ok(['set-capture', '--capture=enabled'])).changed, true)
  assert.equal((await ok(['set-capture', '--capture=enabled'])).changed, false)
  assert.equal((await ok(['set-capture', '--capture=disabled'])).changed, true)
  assert.deepEqual(await rows(`select details->'after'->>'capture_enabled' v from backup_control.admin_events where action='set_capture' order by id`),
    [{ v: 'true' }, { v: 'false' }])
})
scenario('audit_and_history_are_append_only', async () => {
  for (const query of ['update backup_control.admin_events set actor=actor', 'delete from backup_control.admin_events', 'truncate backup_control.admin_events',
    'update backup_control_meta.history set sha256=sha256', 'delete from backup_control_meta.identity'])
    await assert.rejects(root.unsafe(query), (e) => /^CONTROL_(AUDIT|HISTORY)_APPEND_ONLY$/.test(e.message), query)
})
scenario('runtime_password_rotation', async () => {
  await ok(['set-runtime-password'], { env: { BACKUP_CONTROL_LOCAL_AUTOTEST_PASSWORD: NEXT_PASSWORD } })
  await assert.rejects(runtime(RUNTIME_PASSWORD).unsafe('select 1'), (e) => e.code === '28P01')
  assert.equal((await runtime(NEXT_PASSWORD).unsafe('select 1 one'))[0].one, 1)
})
scenario('drift_table_privilege', drift('grant select on backup_control.operators to sobae_backup_control_executor',
  'revoke select on backup_control.operators from sobae_backup_control_executor', 'backup_control.operators'))
scenario('drift_owner_membership', drift('grant sobae_backup_control_owner to sobae_backup_control_executor',
  'revoke sobae_backup_control_owner from sobae_backup_control_executor', 'membership'))
scenario('drift_excess_runtime_attribute', drift('alter role sobae_backup_control_executor createrole',
  'alter role sobae_backup_control_executor nocreaterole', 'role|sobae_backup_control_executor'))
scenario('drift_force_rls_removed', drift('alter table backup_control.jobs no force row level security',
  'alter table backup_control.jobs force row level security', 'relation|backup_control.jobs'))
scenario('drift_policy_added', drift('create policy extra on backup_control.jobs to sobae_backup_control_api using (true)',
  'drop policy extra on backup_control.jobs', 'policy|backup_control.jobs.extra'))
scenario('drift_overload_added', drift('create function backup_control.fn_overview(p text) returns int language sql as $$select 1$$',
  'drop function backup_control.fn_overview(text)', 'routine|backup_control.fn_overview(text)'))
scenario('drift_public_execute', drift('grant execute on function backup_control.fn_require_context(text) to public',
  'revoke execute on function backup_control.fn_require_context(text) from public', 'backup_control.fn_require_context(text)'))
scenario('drift_writable_public_table', drift('create table public.leak(id int); grant insert on public.leak to public',
  'drop table public.leak', 'runtime_writable_relation_count'))
scenario('drift_database_create', drift('grant create on database postgres to sobae_backup_control_executor',
  'revoke create on database postgres from sobae_backup_control_executor', 'runtime_database_create'))
scenario('drift_disabled_trigger', drift('alter table backup_control.admin_events disable trigger admin_events_no_change',
  'alter table backup_control.admin_events enable trigger admin_events_no_change', 'admin_events_no_change'))
scenario('binding_setting_drift_is_checked_separately', async () => {
  await root.unsafe(`update backup_control.binding set package_id='something-else'`)
  try {
    await refused(['verify'], 'CONTROL_BINDING_SETTINGS_DRIFT')
    await refused(['set-capture', '--capture=enabled'], 'CONTROL_BINDING_SETTINGS_DRIFT')
  } finally {
    await root.unsafe('update backup_control.binding set package_id=$1', [targets.local.source.package_id])
  }
})
// Rows changed without the management procedures. At this point: OPERATOR is enabled with all three
// capabilities, VIEWER is registered, disabled, with "view", and capture is disabled.
const auditCount = async () => (await rows('select count(*)::int n from backup_control.admin_events'))[0].n
const refusedSettings = async (code, detail = {}) => {
  const events = await auditCount()
  const value = await refused(['verify'], code)
  for (const [key, expected] of Object.entries(detail)) assert.equal(value[key], expected, key + ' ' + JSON.stringify(value))
  await refused(['set-capture', '--capture=disabled'], code)
  await refused(['set-operator', '--operator-user-id=' + OPERATOR, '--capabilities=view,devices,capture'], code)
  assert.equal((await ok(['status'])).settings_drift, code)
  assert.equal(await auditCount(), events)
}
const unaudited = (apply, undo, code, detail) => async () => {
  await root.unsafe(apply)
  try {
    await refusedSettings(code, detail)
  } finally {
    await root.unsafe(undo)
  }
  await ok(['verify'])
}
const OPERATORS = 'backup_control.operators'
const insertSecond = `insert into ${OPERATORS}(user_id,capabilities) values ('${SECOND}',array['view','devices','capture'])`
const deleteSecond = `delete from ${OPERATORS} where user_id='${SECOND}'`
const insertViewer = `insert into ${OPERATORS}(user_id,enabled,capabilities) values ('${VIEWER}',false,array['view'])`
const deleteViewer = `delete from ${OPERATORS} where user_id='${VIEWER}'`
const viewer = (set) => `update ${OPERATORS} set ${set} where user_id='${VIEWER}'`
const operator = (set) => `update ${OPERATORS} set ${set} where user_id='${OPERATOR}'`

scenario('unaudited_operator_insert_rejected', unaudited(insertSecond, deleteSecond,
  'CONTROL_OPERATOR_STATE_DRIFT', { unaudited: 1, changed: 0, removed: 0 }))
scenario('unaudited_capability_added_rejected', unaudited(viewer("capabilities=array['view','devices','capture']"), viewer("capabilities=array['view']"),
  'CONTROL_OPERATOR_STATE_DRIFT', { unaudited: 0, changed: 1, removed: 0 }))
scenario('unaudited_enable_rejected', unaudited(viewer('enabled=true'), viewer('enabled=false'),
  'CONTROL_OPERATOR_STATE_DRIFT', { changed: 1 }))
scenario('unaudited_disable_and_enable_with_the_same_count_rejected', unaudited(
  operator('enabled=false') + ';' + viewer('enabled=true'), operator('enabled=true') + ';' + viewer('enabled=false'),
  'CONTROL_OPERATOR_STATE_DRIFT', { changed: 2 }))
scenario('unaudited_delete_while_the_auth_user_exists_rejected', unaudited(deleteViewer, insertViewer,
  'CONTROL_OPERATOR_STATE_DRIFT', { unaudited: 0, changed: 0, removed: 1 }))
scenario('unaudited_swap_with_the_same_count_rejected', unaudited(deleteViewer + ';' + insertSecond, deleteSecond + ';' + insertViewer,
  'CONTROL_OPERATOR_STATE_DRIFT', { unaudited: 1, removed: 1 }))
scenario('unaudited_capture_switch_rejected', unaudited(
  'update backup_control.binding set capture_enabled=true', 'update backup_control.binding set capture_enabled=false', 'CONTROL_CAPTURE_STATE_DRIFT'))

// A later procedure call must not launder a manual change: its "before" no longer follows the history.
scenario('procedure_call_after_a_manual_change_breaks_the_audit_chain', async () => {
  await root.unsafe(viewer("capabilities=array['view','capture']"))
  await root.begin(async (tx) => {
    await tx.unsafe('set local role sobae_backup_control_owner')
    await tx.unsafe(`call backup_control.proc_admin_set_operator('isolated-backup-test','${VIEWER}',false,array['view'],null)`)
  })
  try {
    await refusedSettings('CONTROL_AUDIT_HISTORY_BROKEN')
  } finally {
    await tamper('delete from backup_control.admin_events where id=(select max(id) from backup_control.admin_events)')
  }
  await ok(['verify'])
})
// Removing the binding by hand must not reopen the first registration.
scenario('bootstrap_stays_closed_when_rows_are_removed_by_hand', async () => {
  const [binding] = await rows('select * from backup_control.binding')
  const operators = await rows('select user_id,enabled,capabilities from backup_control.operators')
  await root.unsafe('delete from backup_control.operators; delete from backup_control.binding')
  try {
    await refused(['verify'], 'CONTROL_BINDING_SETTINGS_DRIFT')
    await refused(bootstrapArgs, 'CONTROL_BINDING_SETTINGS_DRIFT')
  } finally {
    await root.unsafe('insert into backup_control.binding(project_ref,database_id,package_id,package_sha256,capture_enabled) values ($1,$2,$3,$4,false)',
      [binding.project_ref, binding.database_id, binding.package_id, binding.package_sha256])
    for (const o of operators)
      await root.unsafe('insert into backup_control.operators(user_id,enabled,capabilities) values ($1,$2,$3)', [o.user_id, o.enabled, o.capabilities])
  }
  await ok(['verify'])
})
scenario('auth_user_deletion_cascade_is_not_drift', async () => {
  const args = ['set-operator', '--operator-user-id=' + SECOND, '--capabilities=view,capture']
  await ok(args)
  // The same capabilities in another order are the same registration.
  assert.equal((await ok(['set-operator', '--operator-user-id=' + SECOND, '--capabilities=capture,view'])).changed, false)
  await ok(['set-operator', '--operator-user-id=' + SECOND, '--disable'])
  await ok(args)
  await ok(['verify'])
  await root.unsafe('delete from auth.users where id=$1', [SECOND])
  assert.equal((await rows('select count(*)::int n from backup_control.operators where user_id=$1', [SECOND]))[0].n, 0)
  assert.equal((await ok(['verify'])).enabled_operators, 1)
  assert.equal((await ok(['status'])).settings_drift, null)
  // An Auth user that exists again without its operator row is no longer explained by the cascade.
  await root.unsafe('insert into auth.users values ($1)', [SECOND])
  try {
    await refused(['verify'], 'CONTROL_OPERATOR_STATE_DRIFT')
  } finally {
    await root.unsafe('delete from auth.users where id=$1', [SECOND])
  }
  await ok(['verify'])
})

// The same shapes appearing after registration, with a row removed by hand behind them.
const registerSecond = ['set-operator', '--operator-user-id=' + SECOND, '--capabilities=view']
const secondRow = `insert into backup_control.operators(user_id,capabilities) values ('${SECOND}',array['view'])`
scenario('register_a_second_operator_for_the_visibility_cases', async () => {
  await root.unsafe('insert into auth.users values ($1) on conflict do nothing', [SECOND])
  // The earlier cascade case left an audited operator without a row; a fresh account takes its place.
  await root.unsafe("insert into backup_control.operators(user_id,capabilities) values ($1,array['view','capture'])", [SECOND])
  await ok(registerSecond)
  await ok(['verify'])
})
for (const [name, shape] of Object.entries(HIDING))
  scenario('after_init_' + name + '_never_reports_normal', async () => {
    await root.unsafe('delete from backup_control.operators where user_id=$1', [SECOND])
    try {
      await hidden(shape, async () => {
        const events = await auditCount()
        const hash = await passwordHash()
        for (const args of [['status'], ['verify'], ['plan'], ['set-capture', '--capture=disabled'], registerSecond, ['set-runtime-password']])
          await refused(args, NOT_VISIBLE)
        assert.equal(await auditCount(), events)
        assert.equal(await passwordHash(), hash)
        assert.equal((await rows('select count(*)::int n from backup_control.operators where user_id=$1', [SECOND]))[0].n, 0)
      })
      // With full visibility back, the same state is the unaudited removal it always was.
      assert.equal((await refused(['verify'], 'CONTROL_OPERATOR_STATE_DRIFT')).removed, 1)
    } finally {
      await root.unsafe(secondRow)
    }
    await ok(['verify'])
  })
// The query itself refuses to filter, should the policy appear between the check and the query.
scenario('auth_user_count_errors_instead_of_filtering', () => hidden(HIDING.every_row_hidden, async () => {
  const { countAuthUsers } = await fromSource('src', 'commands.ts')
  await assert.rejects(admin.begin((tx) => countAuthUsers(tx, [OPERATOR])), (e) => e.code === NOT_VISIBLE)
}))
// An administrator without BYPASSRLS, on a table without RLS, sees every row.
for (const [name, apply, undo] of [
  ['without_bypassrls', 'alter role platform_admin nobypassrls', 'alter role platform_admin bypassrls'],
  ['bypassing_enabled_rls', 'alter table auth.users enable row level security', 'alter table auth.users disable row level security'],
])
  scenario('full_visibility_' + name + '_still_tells_removal_from_account_deletion', () => hidden([apply, undo], async () => {
    await ok(['verify'])
    await root.unsafe('delete from backup_control.operators where user_id=$1', [SECOND])
    try {
      assert.equal((await refused(['verify'], 'CONTROL_OPERATOR_STATE_DRIFT')).removed, 1)
    } finally {
      await root.unsafe(secondRow)
    }
    // A real account deletion: the row goes by cascade. Restored afterwards for the next case.
    await root.unsafe('delete from auth.users where id=$1', [SECOND])
    try {
      assert.equal((await ok(['verify'])).enabled_operators, 1)
    } finally {
      await root.unsafe('insert into auth.users values ($1)', [SECOND])
      await root.unsafe(secondRow)
    }
    await ok(['verify'])
  }))
scenario('remove_the_second_account_again', async () => {
  await root.unsafe('delete from auth.users where id=$1', [SECOND])
  await ok(['verify'])
})

// Inheritance and partitions across schemas change which rows a routine reads from a table.
scenario('drift_external_child_of_operators', drift(
  `create table public.operator_child (like backup_control.operators including all);
   alter table public.operator_child inherit backup_control.operators;
   insert into public.operator_child(user_id,capabilities) values ('${SECOND}',array['view'])`,
  'drop table public.operator_child', 'inheritance|backup_control.operators<-public.operator_child'))
scenario('drift_external_parent_of_operators', drift(
  `create table public.operator_parent (like backup_control.operators);
   alter table backup_control.operators inherit public.operator_parent`,
  'alter table backup_control.operators no inherit public.operator_parent; drop table public.operator_parent',
  'inheritance|public.operator_parent<-backup_control.operators'))
scenario('drift_operators_attached_as_external_partition', drift(
  `create table public.operator_partitioned (like backup_control.operators) partition by list (user_id);
   alter table public.operator_partitioned attach partition backup_control.operators default`,
  'alter table public.operator_partitioned detach partition backup_control.operators; drop table public.operator_partitioned',
  'inheritance|public.operator_partitioned<-backup_control.operators'))
scenario('drift_external_child_of_history', drift(
  'create table public.history_child () inherits (backup_control_meta.history)',
  'drop table public.history_child', 'inheritance|backup_control_meta.history<-public.history_child'))

// Tampering with the ledger needs the triggers switched off, which only a superuser can do here.
const tamper = (query, values = []) => root.begin(async (tx) => {
  await tx.unsafe('set local session_replication_role=replica')
  await tx.unsafe(query, values)
})
scenario('tampered_unknown_and_missing_history_rejected', async () => {
  const [second] = await rows('select * from backup_control_meta.history where version=2')
  await tamper(`update backup_control_meta.history set sha256=repeat('0',64) where version=2`)
  await refused(['verify'], 'CONTROL_HISTORY_CHECKSUM_MISMATCH')
  await refused(['plan'], 'CONTROL_HISTORY_CHECKSUM_MISMATCH')
  await tamper('update backup_control_meta.history set sha256=$1 where version=2', [second.sha256])
  await tamper(`insert into backup_control_meta.history(version,filename,sha256,source_commit) values (3,'003_unknown.sql',repeat('0',64),'x')`)
  await refused(['verify'], 'CONTROL_UNKNOWN_APPLIED_VERSION')
  await tamper('delete from backup_control_meta.history where version=3')
  await tamper(`update backup_control_meta.history set version=3 where version=2`)
  await refused(['verify'], 'CONTROL_HISTORY_INVALID')
  await tamper(`update backup_control_meta.history set version=2 where version=3`)
  await ok(['verify'])
})
scenario('roles_without_the_series_schema_are_an_incomplete_state', async () => {
  // Roles are cluster wide, so another database of the same cluster looks half initialized.
  await root.unsafe('create database second_db')
  await preparePlatform(pg, [OPERATOR], 'second_db')
  assert.equal((await ok(['status'], { database: 'second_db' })).state, 'INCOMPLETE')
  await refused(['plan'], 'CONTROL_INCOMPLETE', { database: 'second_db' })
})
scenario('migrate_applies_a_later_file_atomically', async () => {
  const dir = join(out, 'synthetic-series')
  const catalog = join(out, 'synthetic-catalog')
  await mkdir(catalog)
  await cp(join(TOOL, '..', '..', 'sql', 'backup-control', 'migrations'), dir, { recursive: true })
  await cp(join(TOOL, 'catalog', 'v002.json'), join(catalog, 'v002.json'))
  const from = (file) => fromSource('src', file)
  const commands = await from('commands.ts')
  const { REGISTERED } = await from('sqlplan.ts')
  const { loadProfile } = await from('profile.ts')
  const { connectAdmin } = await from('connect.ts')
  const { catalogLines } = await from('catalog.ts')
  const sha = (text) => createHash('sha256').update(text).digest('hex')
  const third = `create table backup_control_meta.synthetic(id int);\nrevoke all on table backup_control_meta.synthetic from public;\n`
  const failing = third + 'select 1/0;\n'
  const profile = loadProfile(join(TOOL, 'targets.json'), 'local')
  const sql = connectAdmin({ host: 'localhost', port: pg.port, database: 'postgres', username: 'platform_admin', password: pg.password,
    ssl: { rejectUnauthorized: true, ca: pg.certificates.server.ca } })
  const run = async (command, body, statements, planned) => {
    await writeFile(join(dir, '003_synthetic.sql'), body)
    return commands.HANDLERS[command]({
      sql, profile, record: { auth_anchor_user_id: OPERATOR }, commit: 'local-autotest', args: { command, plan: planned },
      paths: { ...commands.defaultPaths(TOOL), migrations: dir, catalog },
      registered: { ...REGISTERED, '003_synthetic.sql': { sha256: sha(body), statements } },
      confirm: async () => {}, password: async () => '',
    })
  }
  try {
    // Expected catalog after 003, taken in a transaction that is rolled back.
    const rollback = new Error('ROLLBACK')
    await sql.begin(async (tx) => {
      await tx.unsafe(third)
      await writeFile(join(catalog, 'v003.json'), JSON.stringify(await catalogLines(tx)))
      throw rollback
    }).catch((e) => { if (e !== rollback) throw e })
    const bad = await run('plan', failing, 3)
    await assert.rejects(run('migrate', failing, 3, bad.plan), (e) => e.code === '22012')
    assert.equal((await rows(`select to_regclass('backup_control_meta.synthetic') t, (select count(*)::int from backup_control_meta.history) n`))[0].t, null)
    const good = await run('plan', third, 2)
    assert.equal(good.next, 'migrate')
    await assert.rejects(run('migrate', third, 2, bad.plan), (e) => e.code === 'CONTROL_PLAN_CHANGED')
    assert.deepEqual(await run('migrate', third, 2, good.plan), { applied: 1, version: 3, catalog: 'match' })
    assert.deepEqual((await rows('select version from backup_control_meta.history order by 1')).map((r) => r.version), [1, 2, 3])
  } finally {
    await sql.end({ timeout: 5 })
    await root.unsafe('drop table if exists backup_control_meta.synthetic')
    await tamper('delete from backup_control_meta.history where version=3')
  }
  await ok(['verify'])
})

try {
  pg = await startLocalPostgres(out)
  root = pg.root
  await preparePlatform(pg, [OPERATOR, VIEWER, SECOND])
  admin = pg.connect('platform_admin')
  for (const c of cases) {
    console.log('CASE ' + c.name)
    try {
      await c.run()
      results.push({ name: c.name, ok: true })
    } catch (e) {
      results.push({ name: c.name, ok: false, code: e.code ?? e.name })
      console.log('FAILED ' + c.name + ' ' + String(e.message).slice(0, 400))
    }
  }
} catch (e) {
  fatal = { name: e.name }
  console.log('SETUP_FAILED ' + (e.code ?? e.name) + ' ' + String(e.message).slice(0, 200))
} finally {
  if (pg) try { await pg.stop() } catch { cleanup = false }
  try { assert.deepEqual(dockerBaseline(), before) } catch { cleanup = false }
}
const summary = { expected: cases.length, executed: results.length, passed: results.filter((r) => r.ok).length, failed: results.filter((r) => !r.ok).length, fatal, cleanup, results }
await writeFile(join(out, 'RESULTS.json'), JSON.stringify(summary, null, 2))
await writeFile(join(out, 'CLI_OUTPUTS.txt'), outputs.join(''))
console.log(JSON.stringify({ expected: summary.expected, passed: summary.passed, failed: summary.failed, fatal, cleanup }))
process.exit(summary.passed === cases.length && !fatal && cleanup ? 0 : 1)
