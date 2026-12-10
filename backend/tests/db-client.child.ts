// Runs in its own process (see db-client.test.ts): client.ts caches the connection it creates.
// Real client.ts, real postgres.js, real routers. No query is sent to a database.
import { inspect } from 'node:util'
import { Hono } from 'hono'
import { getSql } from '../src/db/client.js'

const result = (value: unknown) => process.stdout.write('\nRESULT ' + JSON.stringify(value) + '\n')

// Prints a caught error in every way it could reach a log, then reports its shape.
function attempt() {
  try {
    const { options } = getSql()
    // false or the sslmode string without a CA, an object with one.
    const ssl = options.ssl as { rejectUnauthorized?: boolean; ca?: string } | string | false
    return {
      ok: true,
      host: options.host,
      database: options.database,
      prepare: options.prepare,
      ssl: typeof ssl === 'object' ? { keys: Object.keys(ssl).sort(), rejectUnauthorized: ssl.rejectUnauthorized } : ssl,
    }
  } catch (error) {
    const err = error as Error & { code?: string }
    console.error('caught', err)
    console.log(String(err), inspect(err, { showHidden: true, depth: null }), JSON.stringify(err))
    const own = Object.getOwnPropertyNames(err).sort()
    for (const key of own) console.log(key, inspect((err as unknown as Record<string, unknown>)[key], { depth: null }))
    return { ok: false, name: err.name, code: err.code, own, hasCause: 'cause' in err }
  }
}

async function routes() {
  const { default: organizations } = await import('../src/routes/organizations.js')
  const { default: offices } = await import('../src/routes/offices.js')
  const { default: onboarding } = await import('../src/routes/onboarding.js')
  // Authentication is NOT exercised: a synthetic user replaces the auth middleware.
  const app = new Hono<{ Variables: { user: { id: string; email: string } } }>()
  app.use('*', async (c, next) => {
    c.set('user', { id: 'synthetic-user', email: 'synthetic@example.invalid' })
    await next()
  })
  app.route('/organizations', organizations)
  app.route('/offices', offices)
  app.route('/onboarding', onboarding)

  const id = '11111111-1111-4111-8111-111111111111'
  const lifecycle = { confirm_name: 'synthetic' }
  const contact = { postal_code: '0000000', address: 'synthetic', phone: '000', email: 'synthetic@example.invalid' }
  const application = {
    application_id: 'synthetic',
    organization: { ...contact, name: 'synthetic', management_number: 'synthetic', contract_start_date: '2026-01-01' },
    offices: [{ ...contact, code: 'a', name: 'synthetic' }],
    initial_admin: {
      office_code: 'a', last_name: 's', first_name: 's', last_name_kana: 's', first_name_kana: 's',
      login_id: 'synthetic', password: 'synthetic-only',
    },
  }
  const requests: [string, string, unknown?][] = [
    ['GET', '/organizations'],
    ['GET', '/organizations/summary'],
    ['GET', `/organizations/${id}`],
    ['GET', `/organizations/${id}/offices`],
    ['POST', `/organizations/${id}/suspend`, lifecycle],
    ['POST', `/organizations/${id}/reactivate`, lifecycle],
    ['POST', `/organizations/${id}/terminate`, lifecycle],
    ['GET', `/offices/${id}`],
    ['POST', `/offices/${id}/suspend`, lifecycle],
    ['POST', `/offices/${id}/reactivate`, lifecycle],
    ['GET', '/onboarding/service-types'],
    ['POST', '/onboarding/dry-run', application],
    ['POST', '/onboarding/apply', application],
  ]
  const responses = []
  for (const [method, path, body] of requests) {
    const response = await app.request(path, {
      method,
      ...(body ? { headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : {}),
    })
    const text = await response.text()
    console.log('response', text, inspect([...response.headers]))
    responses.push({ route: method + ' ' + path, status: response.status, error: (JSON.parse(text) as { error: string }).error })
  }
  return responses
}

const mode = process.argv[2]
if (mode === 'routes') {
  result(await routes())
} else if (mode === 'recover') {
  // Same process and module: each [url, ca] step is tried in order.
  const steps = JSON.parse(process.env.STEPS!) as [string, string][]
  const seen = []
  let first: unknown
  let sameInstance = true
  for (const [url, ca] of steps) {
    process.env.DATABASE_URL = url
    process.env.DATABASE_TLS_CA_PEM = ca
    const got = attempt()
    seen.push(got)
    if (got.ok) {
      first ??= getSql()
      sameInstance &&= first === getSql()
    }
  }
  result({ seen, sameInstance })
} else {
  result(attempt())
}
process.exit(0)
