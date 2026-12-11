// No database, no network.
import assert from 'node:assert/strict'
import { cp, mkdtemp, readdir, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { rootCertificates } from 'node:tls'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import { parseControlConnection } from '../../../backend/src/backup/connection.ts'
import { parseArgs } from '../src/args.ts'
import { expectedSettings, operatorDrift } from '../src/audit.ts'
import { catalogDifference } from '../src/catalog.ts'
import { defaultPaths, HANDLERS, type Context } from '../src/commands.ts'
import { adminConnectionOptions } from '../src/connect.ts'
import { safeError } from '../src/errors.ts'
import { loadProfile, loadTargetRecord } from '../src/profile.ts'
import { assertRuntimePassword, scramVerifier } from '../src/scram.ts'
import { loadMigrations, splitStatements } from '../src/sqlplan.ts'

const TOOL = fileURLToPath(new URL('..', import.meta.url))
const paths = defaultPaths(TOOL)
const targets = join(TOOL, 'targets.json')
const CA = rootCertificates[0]
const code = (expected: string) => (error: unknown) => (error as { code?: string }).code === expected

describe('connection boundary', () => {
  const good = 'postgresql://fixture:Synth%40Mark@db.fixture.invalid:5432/postgres?sslmode=verify-full'
  test('a plain DNS URL is split into the values the driver receives', () => {
    assert.deepEqual(parseControlConnection(good, CA, 'fixture'), {
      host: 'db.fixture.invalid', port: 5432, database: 'postgres', username: 'fixture', password: 'Synth@Mark',
      ssl: { rejectUnauthorized: true, ca: CA },
    })
  })
  test('Supabase direct and session pooler forms of the same project', () => {
    const ref = 'tbpsvdchvedykufahwgy'
    assert.equal(parseControlConnection(`postgres://postgres:x@db.${ref}.supabase.co:5432/postgres?sslmode=verify-full`, CA, ref).host, `db.${ref}.supabase.co`)
    assert.equal(parseControlConnection(`postgres://sobae_backup_control_executor.${ref}:x@aws-0-ap-northeast-1.pooler.supabase.com:6543/postgres?sslmode=verify-full`, CA, ref).port, 6543)
  })
  const q = '?sslmode=verify-full'
  const rejected: [string, string, string][] = [
    ['IPv4', `postgres://u:SynthMark@127.0.0.1/db${q}`, 'CONTROL_HOST_UNSUPPORTED'],
    ['short IPv4', `postgres://u:SynthMark@127.1/db${q}`, 'CONTROL_HOST_UNSUPPORTED'],
    ['hex IPv4', `postgres://u:SynthMark@0x7f.0x0.0x0.0x1/db${q}`, 'CONTROL_HOST_UNSUPPORTED'],
    ['integer IPv4', `postgres://u:SynthMark@2130706433/db${q}`, 'CONTROL_HOST_UNSUPPORTED'],
    ['IPv6', `postgres://u:SynthMark@[::1]:5432/db${q}`, 'CONTROL_URL_INVALID'],
    ['host list', `postgres://u:SynthMark@a.invalid,b.invalid/db${q}`, 'CONTROL_URL_INVALID'],
    ['encoded host list', `postgres://u:SynthMark@a.invalid%2Cb.invalid/db${q}`, 'CONTROL_URL_INVALID'],
    ['host override', `postgres://u:SynthMark@a.invalid/db${q}&host=b.invalid`, 'CONTROL_URL_INVALID'],
    ['second sslmode', `postgres://u:SynthMark@a.invalid/db${q}&sslmode=disable`, 'CONTROL_URL_INVALID'],
    ['ssl override', `postgres://u:SynthMark@a.invalid/db?ssl=false&sslmode=verify-full`, 'CONTROL_URL_INVALID'],
    ['sslmode require', 'postgres://u:SynthMark@a.invalid/db?sslmode=require', 'CONTROL_URL_INVALID'],
    ['no sslmode', 'postgres://u:SynthMark@a.invalid/db', 'CONTROL_URL_INVALID'],
    ['two @', `postgres://u:Synth@Mark@a.invalid/db${q}`, 'CONTROL_URL_INVALID'],
    ['raw slash', `postgres://u:12/SynthMark@a.invalid/db${q}`, 'CONTROL_URL_INVALID'],
    ['raw hash', `postgres://u:12#SynthMark@a.invalid/db${q}`, 'CONTROL_URL_INVALID'],
    ['raw comma', `postgres://u:Synth,Mark@a.invalid/db${q}`, 'CONTROL_URL_INVALID'],
    ['raw colon', `postgres://u:Synth:Mark@a.invalid/db${q}`, 'CONTROL_URL_INVALID'],
    ['bad encoding', `postgres://u:SynthMark%E0%A4@a.invalid/db${q}`, 'CONTROL_URL_INVALID'],
    ['port out of range', `postgres://u:SynthMark@a.invalid:99999/db${q}`, 'CONTROL_URL_INVALID'],
    ['socket path', `postgres://u:SynthMark@%2Ftmp/db${q}`, 'CONTROL_URL_INVALID'],
    ['space', ` postgres://u:SynthMark@a.invalid/db${q}`, 'CONTROL_URL_INVALID'],
    ['other project direct', `postgres://u:SynthMark@db.other.supabase.co/db${q}`, 'CONTROL_BINDING_MISMATCH'],
    ['other project pooler', `postgres://u.other:SynthMark@x.pooler.supabase.com/db${q}`, 'CONTROL_BINDING_MISMATCH'],
  ]
  for (const [name, url, expected] of rejected)
    test(`${name} is refused with a fixed code and nothing from the input`, () => {
      assert.throws(() => parseControlConnection(url, CA, 'fixture'), (error: Error & { code?: string; cause?: unknown }) => {
        assert.equal(error.code, expected)
        assert.equal(error.message, expected)
        assert.equal(error.cause, undefined)
        assert.ok(!/synth/i.test(JSON.stringify(error) + error.stack))
        return true
      })
    })
  for (const [name, pem] of [['text', 'SynthMark'], ['key', '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----'],
    ['trailing text', CA + 'SynthMark'], ['broken certificate', '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----']])
    test(`CA PEM with ${name} is refused`, () => assert.throws(() => parseControlConnection(good, pem, 'fixture'), code('CONTROL_CA_INVALID')))
})

describe('environment and target', () => {
  const profile = (environment: 'local' | 'staging' | 'production') => loadProfile(targets, environment)
  const url = (user: string, host: string, port = 5432) => `postgresql://${user}:SynthMark@${host}:${port}/postgres?sslmode=verify-full`
  const env = (value: string) => ({ BACKUP_CONTROL_ADMIN_DATABASE_URL: value, BACKUP_CONTROL_TLS_CA_PEM: CA })
  const staging = 'tbpsvdchvedykufahwgy'
  test('fixed profiles', () => {
    assert.equal(profile('staging').capture_allowed, false)
    assert.equal(profile('production').writes_enabled, false)
    assert.equal(profile('production').source.database_id, 'b898ff74-5941-5a52-b6a9-814d886dd852')
    assert.equal(new Set(['local', 'staging', 'production'].map((e) => profile(e as 'local').control_database_id)).size, 3)
  })
  test('partial configuration is refused', () => {
    assert.throws(() => adminConnectionOptions({}, profile('local')), code('CONTROL_ADMIN_URL_NOT_SET'))
    assert.throws(() => adminConnectionOptions({ BACKUP_CONTROL_ADMIN_DATABASE_URL: url('postgres', 'localhost') }, profile('local')), code('CONTROL_CA_NOT_SET'))
    assert.throws(() => adminConnectionOptions({ CONSOLE_ADMIN_DATABASE_URL: url('postgres', 'localhost') }, profile('local')), code('CONTROL_ADMIN_URL_NOT_SET'))
  })
  test('local accepts localhost only', () => {
    assert.equal(adminConnectionOptions(env(url('postgres', 'localhost', 15432)), profile('local')).host, 'localhost')
    assert.throws(() => adminConnectionOptions(env(url('postgres', 'a.invalid')), profile('local')), code('CONTROL_HOST_NOT_FOR_ENVIRONMENT'))
  })
  test('staging accepts only its own direct or session pooler endpoint on 5432', () => {
    for (const value of [url('postgres', `db.${staging}.supabase.co`), url(`postgres.${staging}`, 'aws-0-x.pooler.supabase.com')])
      assert.ok(adminConnectionOptions(env(value), profile('staging')))
    for (const value of [url('postgres', 'localhost'), url('postgres', 'a.invalid'), url(`postgres.${staging}`, 'aws-0-x.pooler.supabase.com', 6543),
      url(`other.${staging}`, 'aws-0-x.pooler.supabase.com')])
      assert.throws(() => adminConnectionOptions(env(value), profile('staging')), code('CONTROL_HOST_NOT_FOR_ENVIRONMENT'))
  })
  test('production needs the explicit permission variable', () => {
    const value = env(url('postgres', 'db.ijaytypfodbfxnhhsxmt.supabase.co'))
    assert.throws(() => adminConnectionOptions(value, profile('production')), code('CONTROL_PRODUCTION_NOT_ALLOWED'))
    assert.ok(adminConnectionOptions({ ...value, BACKUP_CONTROL_ALLOW_PRODUCTION: '1' }, profile('production')))
  })
  test('the target record must be complete and name this environment', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bc-unit-'))
    const file = join(dir, 'record.json')
    const record = {
      environment: 'staging', project_ref: staging, auth_issuer: `https://${staging}.supabase.co/auth/v1`,
      auth_anchor_user_id: '11111111-1111-4111-8111-111111111111', source: 'supabase-dashboard', confirmed_by: 'synthetic', confirmed_at: '2026-12-10',
    }
    const load = async (value: unknown) => {
      await writeFile(file, JSON.stringify(value))
      return loadTargetRecord(file, profile('staging'))
    }
    try {
      assert.equal((await load(record)).auth_anchor_user_id, record.auth_anchor_user_id)
      await assert.rejects(load({ ...record, source: 'connection-url' }), code('CONTROL_TARGET_RECORD_INVALID'))
      await assert.rejects(load({ ...record, extra: 1 }), code('CONTROL_TARGET_RECORD_INVALID'))
      await assert.rejects(load({ ...record, auth_anchor_user_id: 'x' }), code('CONTROL_TARGET_RECORD_INVALID'))
      await assert.rejects(load({ ...record, environment: 'production' }), code('CONTROL_TARGET_RECORD_MISMATCH'))
      await assert.rejects(load({ ...record, project_ref: 'ijaytypfodbfxnhhsxmt' }), code('CONTROL_TARGET_RECORD_MISMATCH'))
      const example = await readFile(join(TOOL, 'target-record.example.json'), 'utf8')
      await assert.rejects(load(JSON.parse(example)), code('CONTROL_TARGET_RECORD_INVALID'))
    } finally {
      await rm(dir, { recursive: true })
    }
  })
  test('staging refuses to enable capture before any statement', async () => {
    const context = { profile: profile('staging'), args: { command: 'set-capture', capture: true } } as unknown as Context
    await assert.rejects(HANDLERS['set-capture'](context), code('CONTROL_CAPTURE_NOT_ALLOWED_HERE'))
  })
})

describe('arguments', () => {
  const base = ['--environment=local', '--target-record=r.json']
  const user = '--operator-user-id=11111111-1111-4111-8111-111111111111'
  test('accepted forms', () => {
    assert.equal(parseArgs(['status', ...base]).command, 'status')
    assert.deepEqual(parseArgs(['bootstrap', ...base, user, '--capabilities=view,devices']).capabilities, ['view', 'devices'])
    assert.deepEqual(parseArgs(['set-operator', ...base, user, '--disable']).capabilities, [])
  })
  for (const argv of [['apply', ...base], ['status', ...base, '--yes'], ['status', ...base, '--url=postgres://x'], ['status', ...base, '--commit=' + 'a'.repeat(40)],
    ['status', '--environment=dev', '--target-record=r'], ['status', '--environment=local'], ['init', ...base], ['init', ...base, '--plan=abc'],
    ['bootstrap', ...base, user], ['bootstrap', ...base, '--capabilities=view'], ['bootstrap', ...base, user, '--capabilities=view,view'],
    ['bootstrap', ...base, user, '--capabilities=admin'], ['set-capture', ...base, '--capture=on'], ['status', ...base, '--environment=local'],
    ['set-runtime-password', ...base, '--password=x']])
    test('refused: ' + argv.join(' ').slice(0, 70), () => assert.throws(() => parseArgs(argv), /^ControlSafeError: CONTROL_/))
})

describe('files', () => {
  test('both files load with their registered checksum and statement count', () => {
    assert.deepEqual(loadMigrations(paths.migrations).map((f) => [f.version, f.statements.length]), [[1, 23], [2, 19]])
  })
  test('statements are split outside quotes, comments and dollar bodies', () => {
    assert.deepEqual(splitStatements("-- a;\nselect ';'; /* ; /* ; */ */ do $a$ begin; end $a$;\n"), ["-- a;\nselect ';'", "/* ; /* ; */ */ do $a$ begin; end $a$"])
    assert.deepEqual(splitStatements('select 1; -- trailing'), ['select 1'])
    for (const sql of ["select 'x", 'do $$ x', '/* x']) assert.throws(() => splitStatements(sql), code('CONTROL_SQL_UNTERMINATED'))
  })
  const mutate = async (change: (dir: string) => Promise<void>, expected: string) => {
    const dir = await mkdtemp(join(tmpdir(), 'bc-files-'))
    try {
      await cp(paths.migrations, dir, { recursive: true })
      await change(dir)
      assert.throws(() => loadMigrations(dir), code(expected))
    } finally {
      await rm(dir, { recursive: true })
    }
  }
  test('changed bytes are refused', () => mutate(async (dir) => {
    const file = join(dir, '001_control_plane.sql')
    await writeFile(file, (await readFile(file, 'utf8')) + '\n')
  }, 'CONTROL_MIGRATION_CHECKSUM_MISMATCH'))
  test('a gap is refused', () => mutate((dir) => rename(join(dir, '002_operations_roles.sql'), join(dir, '003_operations_roles.sql')), 'CONTROL_MIGRATION_SEQUENCE_INVALID'))
  test('a repeated number is refused', () => mutate((dir) => writeFile(join(dir, '002_zz.sql'), 'select 1;'), 'CONTROL_MIGRATION_SEQUENCE_INVALID'))
  test('an unregistered file is refused', () => mutate((dir) => writeFile(join(dir, '003_extra.sql'), 'select 1;'), 'CONTROL_MIGRATION_NOT_REGISTERED'))
  test('a missing file is refused', () => mutate((dir) => rm(join(dir, '002_operations_roles.sql')), 'CONTROL_MIGRATION_MISSING'))
  test('new files hold no top level transaction control', async () => {
    for (const name of await readdir(paths.migrations))
      for (const statement of splitStatements(await readFile(join(paths.migrations, name), 'utf8')))
        assert.ok(!/^(BEGIN|COMMIT|ROLLBACK)\b/i.test(statement.replace(/^(\s*--.*\n)+/, '')))
  })
})

describe('output and secrets', () => {
  test('driver errors become fixed codes without their text', () => {
    for (const [error, expected] of [
      [Object.assign(new Error('SynthMark'), { code: 'ERR_TLS_CERT_ALTNAME_INVALID' }), 'CONTROL_TLS_REJECTED'],
      [Object.assign(new Error('SynthMark'), { code: 'ECONNREFUSED' }), 'CONTROL_CONNECT_FAILED'],
      [Object.assign(new Error('SynthMark'), { code: '28P01' }), 'CONTROL_DATABASE_ERROR'],
      [Object.assign(new Error('CONTROL_BUSY'), { code: 'P0001' }), 'CONTROL_BUSY'],
      [Object.assign(new Error('SynthMark'), { code: 'P0001' }), 'CONTROL_DATABASE_ERROR'],
      [new Error('postgresql://u:SynthMark@host/db'), 'CONTROL_UNEXPECTED'],
    ] as const) {
      const safe = safeError(error)
      assert.equal(safe.code, expected)
      assert.ok(!JSON.stringify([safe.message, safe.detail]).includes('SynthMark'))
    }
  })
  test('password policy', () => {
    for (const bad of ['', 'short', 'a'.repeat(23), 'a'.repeat(24) + ' ', 'あ'.repeat(30)]) assert.throws(() => assertRuntimePassword(bad), code('CONTROL_PASSWORD_POLICY'))
    const verifier = scramVerifier('Synthetic-Password-0123456789', Buffer.alloc(16, 1))
    assert.match(verifier, /^SCRAM-SHA-256\$4096:AQEBAQEBAQEBAQEBAQEBAQ==\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/)
    assert.ok(!verifier.includes('Synthetic'))
  })
  test('catalog difference reports names only', () => {
    assert.deepEqual(catalogDifference(['role|a|super=true', 'x|y|1'], ['role|a|super=false', 'x|y|1']), ['role|a'])
  })
})

describe('settings expected from the audit', () => {
  const A = '11111111-1111-4111-8111-111111111111'
  const B = '22222222-2222-4222-8222-222222222222'
  const state = (enabled: boolean, ...capabilities: string[]) => ({ enabled, capabilities })
  const bootstrap = { action: 'bootstrap', target_user: A, details: { before: null, after: { ...state(true, 'view', 'devices'), capture_enabled: false } } }
  const operator = (user: string, before: object | null, after: object) => ({ action: 'set_operator', target_user: user, details: { before, after } })
  const capture = (before: boolean, after: boolean) =>
    ({ action: 'set_capture', target_user: null, details: { before: { capture_enabled: before }, after: { capture_enabled: after } } })
  const history = [
    bootstrap,
    { action: 'set_runtime_credential', target_user: null, details: { role: 'x' } },
    operator(B, null, state(true, 'view')),
    operator(B, state(true, 'view'), state(false, 'view')),
    capture(false, true),
  ]
  const rows = [
    { user_id: A, enabled: true, capabilities: ['devices', 'view'] },
    { user_id: B, enabled: false, capabilities: ['view'] },
  ]

  test('a continuous history gives the current state; capability order does not matter', () => {
    const expected = expectedSettings(history)
    assert.deepEqual([expected.bootstrapped, expected.broken, expected.capture], [true, false, true])
    assert.deepEqual(operatorDrift(expected, rows), { unaudited: 0, changed: 0, missing: [] })
  })
  test('added, changed, repeated and missing rows are each counted', () => {
    const expected = expectedSettings(history)
    assert.equal(operatorDrift(expected, [...rows, { user_id: 'other', enabled: true, capabilities: [] }]).unaudited, 1)
    assert.equal(operatorDrift(expected, [rows[0], { ...rows[1], enabled: true }]).changed, 1)
    assert.equal(operatorDrift(expected, [rows[0], { ...rows[1], capabilities: ['view', 'view'] }]).changed, 1)
    assert.equal(operatorDrift(expected, [{ ...rows[0], capabilities: ['view'] }, rows[1]]).changed, 1)
    assert.deepEqual(operatorDrift(expected, [rows[0]]).missing, [B])
  })
  test('a history that does not continue is broken', () => {
    for (const events of [
      [operator(B, null, state(true, 'view'))],
      [bootstrap, bootstrap],
      [bootstrap, operator(B, state(true, 'view'), state(false, 'view'))],
      [...history, operator(B, null, state(true, 'view'))],
      [...history, operator(B, state(true, 'view'), state(false, 'view'))],
      [...history, capture(false, true)],
      [bootstrap, { action: 'set_operator', target_user: B, details: { after: state(true, 'view') } }],
      [bootstrap, { action: 'unknown', target_user: null, details: { before: null, after: {} } }],
    ]) assert.equal(expectedSettings(events).broken, true, JSON.stringify(events.at(-1)))
  })
})
