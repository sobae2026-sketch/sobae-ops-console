// Business DB client: configuration errors must never carry the connection string, password, key or PEM.
// Run: node --import tsx --test tests/db-client.test.ts   (no database, no network)
import test, { describe } from 'node:test'
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { rootCertificates } from 'node:tls'
import { fileURLToPath } from 'node:url'

const backend = fileURLToPath(new URL('..', import.meta.url))
const child = fileURLToPath(new URL('./db-client.child.ts', import.meta.url))
const CA = rootCertificates[0] // any public certificate: nothing connects
// Every synthetic secret contains MARK. Host names get lower-cased by URL parsing, hence the /i.
const MARK = /synthmark/i
const HOST = 'db.example.invalid'
const inherited = Object.fromEntries(
  Object.entries(process.env).filter(([key]) => !/^(PG|DATABASE_|NODE_TLS|NODE_OPTIONS)/i.test(key)),
)

function run(env: Record<string, string>, mode = 'init'): Promise<{ result: any; output: string }> {
  return new Promise((resolve, reject) => {
    execFile(process.execPath, ['--import', 'tsx', child, mode], { cwd: backend, env: { ...inherited, ...env }, timeout: 60000 },
      (error, stdout, stderr) => {
        const line = stdout.split('\n').find((l) => l.startsWith('RESULT '))
        // Never echo the child's output in a failure message.
        if (!line) return reject(new Error('child failed: ' + (error?.code ?? 'no result')))
        resolve({ result: JSON.parse(line.slice(7)), output: stdout.replace(line, '') + stderr })
      })
  })
}

function assertSafe(output: string) {
  assert.ok(!MARK.test(output), 'a synthetic secret reached the output')
  assert.ok(!output.includes(HOST), 'the connection string host reached the output')
  assert.ok(!output.includes(CA.split('\n')[1]), 'PEM content reached the output')
  assert.ok(!/BEGIN [A-Z ]*(KEY|CERTIFICATE)/.test(output), 'PEM header reached the output')
}

function assertFixedError(result: any, code: string) {
  assert.equal(result.ok, false, 'configuration was accepted')
  assert.equal(result.code, code)
  assert.equal(result.hasCause, false)
  assert.deepEqual(result.own, ['code', 'message', 'name', 'stack'])
}

const password = 'SynthMark-%40%2F%3F%23%2C%3A%25-SynthMark'
const good = `postgresql://fixture:${password}@${HOST}:5432/postgres?sslmode=verify-full`

const invalid: [string, string][] = [
  ['bracketed non-IPv6 host', 'postgresql://fixture:SynthMark@[bad]/postgres'],
  ['space in host', 'postgresql://fixture:SynthMark@bad host/postgres'],
  ['port out of range', `postgresql://fixture:SynthMark@${HOST}:99999/postgres`],
  ['port not a number', `postgresql://fixture:SynthMark@${HOST}:SynthMark/postgres`],
  ['bad percent encoding in password', `postgresql://fixture:SynthMark%E0%A4%A@${HOST}/postgres`],
  ['bad percent encoding in host', 'postgresql://fixture:SynthMark@%zz/postgres'],
  ['surrounding quotes', `"postgresql://fixture:SynthMark@${HOST}/postgres"`],
  ['key=value format', `host=${HOST} password=SynthMark`],
  ['scheme missing', `fixture:SynthMark@${HOST}:5432/postgres`],
  ['unsupported target_session_attrs', `postgresql://fixture:x@${HOST}/postgres?target_session_attrs=SynthMark`],
  // postgres.js accepts these and would put password pieces into host or database name.
  ['unencoded slash', `postgresql://fixture:12/SynthMark@${HOST}:5432/postgres`],
  ['unencoded question mark', `postgresql://fixture:12?SynthMark@${HOST}:5432/postgres`],
  ['unencoded hash', `postgresql://fixture:12#SynthMark@${HOST}:5432/postgres`],
  ['unencoded at then slash', `postgresql://fixture:a@SynthMark/b@${HOST}:5432/postgres`],
  ['unencoded at then comma', `postgresql://fixture:a@SynthMark1,SynthMark2@${HOST}:5432/postgres`],
  // postgres.js decodes what follows the first "@" before it looks for "," (host list) and "/" (socket path).
  ['unencoded at then %2C', `postgresql://fixture:p@SynthMark1%2CSynthMark2@${HOST}/postgres`],
  ['unencoded at then %2c', `postgresql://fixture:p@SynthMark1%2cSynthMark2@${HOST}/postgres`],
  ['unencoded at then %2C%2F', `postgresql://fixture:p@SynthMark%2C%2Fmissing-local-socket@${HOST}/postgres`],
  ['unencoded at then %2f%2c', `postgresql://fixture:p@%2fSynthMark1%2cSynthMark2@${HOST}/postgres`],
  ['unencoded at then raw comma and %2F', `postgresql://fixture:p@%2FSynthMark1,SynthMark2@${HOST}/postgres`],
  // It cuts at "/" and "?" only, so a comma in a fragment counts as well.
  ['unencoded at, comma in fragment', `postgresql://fixture:p@SynthMark@${HOST}#a,b`],
  ['unencoded at, %2C in fragment', `postgresql://fixture:p@SynthMark@${HOST}#a%2Cb`],
]

describe('db client', { concurrency: 8 }, () => {
  for (const [name, url] of invalid) {
    for (const [label, ca] of [['without CA', ''], ['with CA', CA]]) {
      test(`invalid URL, ${name}, ${label}: fixed code only`, async () => {
        const { result, output } = await run({ DATABASE_URL: url, DATABASE_TLS_CA_PEM: ca })
        assertFixedError(result, 'DATABASE_CONFIG_INVALID')
        assertSafe(output)
        assert.ok(output.includes('DATABASE_CONFIG_INVALID'))
      })
    }
  }

  const keyBlock = '-----BEGIN PRIVATE KEY-----\nSynthMarkKeyMaterial\n-----END PRIVATE KEY-----\n'
  for (const [name, env, code] of [
    ['CA is not PEM', { DATABASE_URL: good, DATABASE_TLS_CA_PEM: 'SynthMark' }, 'DATABASE_TLS_CA_INVALID'],
    ['CA is a private key', { DATABASE_URL: good, DATABASE_TLS_CA_PEM: keyBlock }, 'DATABASE_TLS_CA_INVALID'],
    ['IP host with CA', { DATABASE_URL: 'postgresql://fixture:SynthMark@127.0.0.1/postgres', DATABASE_TLS_CA_PEM: CA },
      'DATABASE_TLS_HOST_UNSUPPORTED'],
    ['two hosts with CA', { DATABASE_URL: `postgresql://fixture:SynthMark@${HOST},${HOST}/postgres`, DATABASE_TLS_CA_PEM: CA },
      'DATABASE_TLS_HOST_UNSUPPORTED'],
  ] as const) {
    test(`existing code is kept: ${name}`, async () => {
      const { result, output } = await run(env)
      assertFixedError(result, code)
      assertSafe(output)
    })
  }

  test('DATABASE_URL unset keeps DatabaseNotConfiguredError', async () => {
    const { result } = await run({ DATABASE_URL: '' })
    assert.equal(result.name, 'DatabaseNotConfiguredError')
    assert.equal(result.hasCause, false)
  })

  const accepted: [string, string][] = [
    ['percent-encoded delimiters', good],
    ['postgres:// scheme', `postgres://fixture:pw@${HOST}/postgres`],
    ['upper-case scheme and surrounding space', ` POSTGRESQL://fixture:pw@${HOST}/postgres\n`],
    ['unencoded at sign only', `postgresql://fixture:p@w@${HOST}/postgres`],
    ['unencoded comma only', `postgresql://fixture:p,w@${HOST}/postgres`],
    ['unencoded at sign with %2F only', `postgresql://fixture:p@w%2Fx@${HOST}/postgres`],
    ['encoded comma without an at sign', `postgresql://fixture:p%2Cw@${HOST}/postgres`],
    ['encoded at sign, comma and slash', `postgresql://fixture:p%40w%2cx%2Fy@${HOST}/postgres`],
    ['encoded at sign in database and query', `postgresql://fixture:pw@${HOST}/postgres?application_name=a%40b`],
  ]
  for (const [name, url] of accepted) {
    test(`accepted without CA, unchanged options: ${name}`, async () => {
      const { result } = await run({ DATABASE_URL: url })
      const ssl = url === good ? 'verify-full' : false // the URL's own sslmode, as before
      assert.deepEqual(result, { ok: true, host: [HOST], database: 'postgres', prepare: false, ssl })
    })
    test(`accepted with CA, verification on: ${name}`, async () => {
      const { result } = await run({ DATABASE_URL: url, DATABASE_TLS_CA_PEM: CA })
      // No checkServerIdentity or servername override: Node's own host name check applies.
      assert.deepEqual(result.ssl, { keys: ['ca', 'rejectUnauthorized'], rejectUnauthorized: true })
      assert.deepEqual([result.host, result.prepare], [[HOST], false])
    })
  }

  test('a host list without CA is still accepted', async () => {
    const { result } = await run({ DATABASE_URL: 'postgresql://fixture:pw@one.invalid,two.invalid/postgres' })
    assert.deepEqual(result.host, ['one.invalid', 'two.invalid'])
  })

  test('an encoded-comma host list without CA is still accepted', async () => {
    const { result } = await run({ DATABASE_URL: 'postgresql://fixture:p%40w@one.invalid%2Ctwo.invalid/postgres' })
    assert.deepEqual(result.host, ['one.invalid', 'two.invalid'])
  })

  test('failed initialisation is not cached; a successful client is', async () => {
    const steps = [
      ['postgresql://fixture:SynthMark@[bad]/postgres', ''],
      [good, 'SynthMark'],
      ['postgresql://fixture:SynthMark@127.0.0.1/postgres', CA],
      [good, CA],
      ['postgresql://fixture:SynthMark@[bad]/postgres', ''],
    ]
    const { result, output } = await run({ STEPS: JSON.stringify(steps) }, 'recover')
    assert.deepEqual(result.seen.map((s: any) => (s.ok ? 'ok' : s.code)),
      ['DATABASE_CONFIG_INVALID', 'DATABASE_TLS_CA_INVALID', 'DATABASE_TLS_HOST_UNSUPPORTED', 'ok', 'ok'])
    assert.equal(result.sameInstance, true)
    assertSafe(output)
  })

  for (const [name, env, status, error, logged] of [
    ['invalid URL without CA', { DATABASE_URL: invalid[0][1] }, 500, 'internal_error', 'DATABASE_CONFIG_INVALID'],
    ['%2C%2F after an unencoded at without CA',
      { DATABASE_URL: `postgresql://fixture:p@SynthMark%2C%2Fmissing-local-socket@${HOST}/postgres` },
      500, 'internal_error', 'DATABASE_CONFIG_INVALID'],
    ['%2c%2f after an unencoded at with CA',
      { DATABASE_URL: `postgresql://fixture:p@SynthMark%2c%2fmissing-local-socket@${HOST}/postgres`, DATABASE_TLS_CA_PEM: CA },
      500, 'internal_error', 'DATABASE_CONFIG_INVALID'],
    ['invalid URL with CA', { DATABASE_URL: invalid[0][1], DATABASE_TLS_CA_PEM: CA }, 500, 'internal_error', 'DATABASE_CONFIG_INVALID'],
    ['invalid CA', { DATABASE_URL: good, DATABASE_TLS_CA_PEM: keyBlock }, 500, 'internal_error', 'DATABASE_TLS_CA_INVALID'],
    ['not configured', { DATABASE_URL: '' }, 503, 'database_not_configured', ''],
  ] as const) {
    test(`all 13 routes that call getSql, ${name}: ${status}, nothing secret in logs or body`, async () => {
      const { result, output } = await run(env, 'routes')
      assert.equal(result.length, 13)
      for (const response of result) assert.deepEqual([response.status, response.error], [status, error], response.route)
      assert.ok(!MARK.test(output), 'a synthetic secret reached a log or body')
      assert.ok(!output.includes(HOST), 'the connection string host reached a log or body')
      assert.ok(!/BEGIN [A-Z ]*KEY/.test(output), 'key material reached a log or body')
      if (logged) assert.ok(output.split(logged).length > 13, 'every route logs the fixed code')
    })
  }
})
