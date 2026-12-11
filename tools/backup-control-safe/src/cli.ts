import { execFileSync } from 'node:child_process'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { askForCode, generateCode } from '../../migrate-safe/src/confirm.ts'
import { collectGitInfo, evaluateGitGuard } from '../../migrate-safe/src/git.ts'
import { parseArgs, WRITE_COMMANDS, type Args } from './args.ts'
import { defaultPaths, HANDLERS } from './commands.ts'
import { adminConnectionOptions, connectAdmin } from './connect.ts'
import { ControlSafeError, safeError } from './errors.ts'
import { loadProfile, loadTargetRecord } from './profile.ts'
import { askHidden } from './prompt.ts'
import { assertRuntimePassword } from './scram.ts'

const TOOL_DIR = join(dirname(fileURLToPath(import.meta.url)), '..')
const REPO_ROOT = resolve(TOOL_DIR, '..', '..')

const head = (): string => {
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: REPO_ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim()
  } catch {
    throw new ControlSafeError('CONTROL_GIT_UNAVAILABLE')
  }
}

// Writes run only from the reviewed commit: named on the command line, equal to HEAD, with a clean
// tree, on the branch of that environment and identical to origin.
function reviewedCommit(args: Args): string {
  if (!args.commit) throw new ControlSafeError('CONTROL_ARGUMENT_REQUIRED', { option: 'commit' })
  const branch = args.environment === 'production' ? 'main' : 'staging'
  let info
  let dirty
  try {
    info = collectGitInfo(REPO_ROOT, 'sql/backup-control', undefined, branch)
    dirty = execFileSync('git', ['status', '--porcelain', '--untracked-files=all'], { cwd: REPO_ROOT, encoding: 'utf8' }).trim()
  } catch {
    throw new ControlSafeError('CONTROL_GIT_UNAVAILABLE')
  }
  if (info.head !== args.commit) throw new ControlSafeError('CONTROL_COMMIT_MISMATCH')
  if (dirty) throw new ControlSafeError('CONTROL_SOURCE_NOT_CLEAN')
  if (!evaluateGitGuard(info).ok) throw new ControlSafeError('CONTROL_BRANCH_NOT_REVIEWED', { required: branch })
  return info.head
}

async function main(): Promise<number> {
  let command = 'unknown'
  try {
    const args = parseArgs(process.argv.slice(2))
    command = args.command
    const profile = loadProfile(join(TOOL_DIR, 'targets.json'), args.environment)
    const record = loadTargetRecord(resolve(args.targetRecord), profile)
    const options = adminConnectionOptions(process.env, profile)
    const writes = (WRITE_COMMANDS as readonly string[]).includes(args.command)
    // Test mode: only the local profile, whose host must be "localhost" with a verified certificate.
    const autotest = args.environment === 'local' && process.env.BACKUP_CONTROL_LOCAL_AUTOTEST === '1'
    if (writes && !profile.writes_enabled) throw new ControlSafeError('CONTROL_PRODUCTION_BACKUP_PROCEDURE_UNCONFIRMED')
    // The plan digest includes the commit, so plan and init/migrate must be run from the same one.
    const commit = autotest ? 'local-autotest' : writes ? reviewedCommit(args) : args.command === 'plan' ? head() : 'read-only'
    const sql = connectAdmin(options)
    try {
      const result = await HANDLERS[args.command]({
        sql,
        args,
        profile,
        record,
        paths: defaultPaths(TOOL_DIR),
        commit,
        confirm: async (summary) => {
          console.log(JSON.stringify({ environment: args.environment, ...summary }))
          if (autotest) return
          if (!(await askForCode(generateCode()))) throw new ControlSafeError('CONTROL_CONFIRMATION_REJECTED')
        },
        password: async () => {
          if (autotest) return process.env.BACKUP_CONTROL_LOCAL_AUTOTEST_PASSWORD ?? ''
          const first = await askHidden('runtime LOGINのパスワード(非表示、24文字以上の半角英数記号): ')
          assertRuntimePassword(first)
          if ((await askHidden('もう一度: ')) !== first) throw new ControlSafeError('CONTROL_PASSWORD_MISMATCH')
          return first
        },
      })
      console.log(JSON.stringify({ ok: true, command, environment: args.environment, ...result }))
      return 0
    } finally {
      await sql.end({ timeout: 5 })
    }
  } catch (error) {
    // Nothing of the underlying error beyond a fixed code is printed or kept.
    const safe = safeError(error)
    console.log(JSON.stringify({ ok: false, command, code: safe.code, ...safe.detail }))
    return 1
  }
}

process.exitCode = await main()
