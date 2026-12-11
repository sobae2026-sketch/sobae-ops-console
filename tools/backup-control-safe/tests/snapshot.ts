// Developer tool: writes catalog/vNNN.json from a disposable local database, through the same apply
// path as "init", as a non-superuser administrator, and rolls everything back.
//   node --import tsx tests/snapshot.ts --run-local-docker <new directory>
// The written file is part of the review: every changed line must be explained.
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { catalogLines, snapshotName } from '../src/catalog.ts'
import { applyFile, defaultPaths } from '../src/commands.ts'
import { loadMigrations, splitStatements } from '../src/sqlplan.ts'
// @ts-expect-error plain JavaScript helper shared with the other local tests
import { preparePlatform, startLocalPostgres } from './local-pg.mjs'

if (process.argv.length !== 4 || process.argv[2] !== '--run-local-docker') {
  console.error('EXPLICIT_LOCAL_DOCKER_FLAG_AND_NEW_OUTPUT_REQUIRED')
  process.exit(2)
}
const out = resolve(process.argv[3])
await mkdir(out)
const paths = defaultPaths(fileURLToPath(new URL('..', import.meta.url)))
const files = loadMigrations(paths.migrations)
const pg = await startLocalPostgres(out)
try {
  await preparePlatform(pg, [])
  const admin = pg.connect('platform_admin')
  const rollback = new Error('ROLLBACK')
  let lines: string[] = []
  await admin.begin(async (tx: Parameters<typeof catalogLines>[0]) => {
    for (const statement of splitStatements(await readFile(paths.meta, 'utf8'))) await tx.unsafe(statement)
    for (const file of files) await applyFile(tx, { commit: 'snapshot' }, file)
    lines = await catalogLines(tx)
    throw rollback
  }).catch((error: unknown) => {
    if (error !== rollback) throw error
  })
  const target = join(paths.catalog, snapshotName(files.length))
  await writeFile(target, JSON.stringify(lines, null, 1) + '\n')
  console.log(JSON.stringify({ written: snapshotName(files.length), lines: lines.length }))
} finally {
  await pg.stop()
}
