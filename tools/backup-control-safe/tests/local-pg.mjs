// Disposable PostgreSQL 17.6 with TLS for the local tests. Creates one labelled container (data on
// tmpfs, no volume) and removes only that container, identified by its full id and label.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdir, readFile, unlink } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { join } from 'node:path'

const require = createRequire(new URL('../../../backend/package.json', import.meta.url))
export const postgres = require('postgres')

export function dock(args) {
  const r = spawnSync('docker', args, { encoding: 'utf8', windowsHide: true, timeout: 90000 })
  if (r.status !== 0) throw new Error('DOCKER_COMMAND_FAILED')
  return r.stdout.trim()
}

// Existing resources as they are now; compared again after cleanup.
export const dockerBaseline = () => ({
  containers: dock(['ps', '-a', '--no-trunc', '--format', '{{.ID}} {{.State}}']).split('\n').filter(Boolean).sort(),
  volumes: dock(['volume', 'ls', '-q']).split('\n').filter(Boolean).sort(),
  networks: dock(['network', 'ls', '-q', '--no-trunc']).split('\n').filter(Boolean).sort(),
})

function openssl(args) {
  const exe = process.env.BACKUP_TEST_OPENSSL
  if (!exe) throw new Error('TEST_OPENSSL_REQUIRED')
  const r = spawnSync(exe, args, { encoding: 'utf8', windowsHide: true, timeout: 30000 })
  if (r.status !== 0) throw new Error('TEST_OPENSSL_FAILED')
}

// A CA and a server certificate signed by it for exactly the given DNS name.
export async function makeCertificate(dir, name, dnsName) {
  const at = (file) => join(dir, name + file)
  openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', at('-ca.key'), '-out', at('-ca.crt'), '-days', '2',
    '-subj', '/CN=sobae-local-test-ca-' + name, '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign'])
  openssl(['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', at('.key'), '-out', at('.csr'), '-subj', '/CN=' + dnsName,
    '-addext', 'subjectAltName=DNS:' + dnsName])
  openssl(['x509', '-req', '-in', at('.csr'), '-CA', at('-ca.crt'), '-CAkey', at('-ca.key'), '-CAcreateserial', '-out', at('.crt'),
    '-days', '2', '-copy_extensions', 'copy'])
  await unlink(at('-ca.key'))
  await unlink(at('.csr'))
  return { ca: await readFile(at('-ca.crt'), 'utf8'), cert: at('.crt'), key: at('.key') }
}

export async function startLocalPostgres(out) {
  const endpoint = dock(['context', 'inspect', '--format', '{{(index .Endpoints "docker").Host}}'])
  if (!endpoint.startsWith('npipe://') || process.env.DOCKER_HOST) throw new Error('LOCAL_DOCKER_REQUIRED')
  const id = 'bc-' + randomUUID().replaceAll('-', '').slice(0, 16)
  const password = 'Local-Synthetic-' + randomBytes(12).toString('hex')
  const tlsDir = join(out, 'private')
  await mkdir(tlsDir)
  const server = await makeCertificate(tlsDir, 'server', 'localhost')
  const wrongName = await makeCertificate(tlsDir, 'wrongname', 'wrong.invalid')
  const otherCa = await makeCertificate(tlsDir, 'other', 'localhost')

  const container = dock(['create', '--name', id, '--label', 'sobae.backup.test=' + id, '--tmpfs', '/var/lib/postgresql/data',
    '-p', '127.0.0.1::5432', '-e', 'POSTGRES_PASSWORD=' + password, 'postgres:17.6-bookworm'])
  assert.match(container, /^[a-f0-9]{64}$/)
  const clients = []
  const stop = async () => {
    for (const sql of clients) await sql.end({ timeout: 5 })
    assert.equal(dock(['inspect', container, '--format', '{{index .Config.Labels "sobae.backup.test"}}']), id)
    dock(['rm', '--force', container])
    for (const file of [server, wrongName, otherCa]) await unlink(file.key).catch(() => {})
  }
  try {
    dock(['start', container])
    const ports = JSON.parse(dock(['inspect', container, '--format', '{{json .NetworkSettings.Ports}}']))['5432/tcp']
    assert.equal(ports.length, 1)
    assert.equal(ports[0].HostIp, '127.0.0.1')
    const port = Number(ports[0].HostPort)
    const connect = (username, userPassword = password, database = 'postgres') => {
      const sql = postgres({ host: '127.0.0.1', port, database, username, password: userPassword, ssl: false, max: 3, prepare: false, connect_timeout: 5, onnotice: () => {} })
      clients.push(sql)
      return sql
    }
    let ready = false
    for (let i = 0; i < 80 && !ready; i++) {
      // Readiness over TCP inside the container: the init-time server listens on the socket only.
      ready = spawnSync('docker', ['exec', container, 'pg_isready', '-h', '127.0.0.1', '-U', 'postgres', '-q'], { windowsHide: true }).status === 0
      if (!ready) await new Promise((r) => setTimeout(r, 500))
    }
    assert.ok(ready, 'TEST_DATABASE_NOT_READY')
    const root = connect('postgres')
    const useCertificate = async (certificate) => {
      dock(['cp', certificate.key, container + ':/tmp/server.key'])
      dock(['cp', certificate.cert, container + ':/tmp/server.crt'])
      dock(['exec', container, 'chown', 'postgres:postgres', '/tmp/server.key', '/tmp/server.crt'])
      dock(['exec', container, 'chmod', '600', '/tmp/server.key'])
      await root.unsafe("alter system set ssl_cert_file='/tmp/server.crt'")
      await root.unsafe("alter system set ssl_key_file='/tmp/server.key'")
      await root.unsafe("alter system set ssl='on'")
      await root.unsafe('select pg_reload_conf()')
      await new Promise((r) => setTimeout(r, 700))
    }
    await useCertificate(server)
    return { id, container, port, password, root, connect, stop, useCertificate, certificates: { server, wrongName, otherCa } }
  } catch (error) {
    await stop()
    throw error
  }
}

// The shape of a Supabase Auth project as far as this series needs it: the platform roles,
// auth.users, and an administrator that is NOT a superuser (like Supabase's "postgres").
export async function preparePlatform(pg, userIds, database = 'postgres') {
  await pg.root.unsafe(`do $$ begin
    if not exists (select 1 from pg_roles where rolname='anon') then
      create role anon; create role authenticated; create role service_role;
      create role platform_admin login createrole createdb bypassrls nosuperuser password '${pg.password}';
    end if; end $$`)
  const sql = database === 'postgres' ? pg.root : pg.connect('postgres', pg.password, database)
  await sql.unsafe(`grant create on database "${database}" to platform_admin;
    create schema auth; create table auth.users(id uuid primary key);
    grant usage on schema auth to platform_admin; grant select, references on auth.users to platform_admin`)
  for (const id of userIds) await sql.unsafe('insert into auth.users values ($1)', [id])
}
