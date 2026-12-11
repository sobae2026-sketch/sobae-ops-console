import { ControlSafeError } from './errors.ts'

export const READ_COMMANDS = ['status', 'plan', 'verify'] as const
export const WRITE_COMMANDS = ['init', 'migrate', 'bootstrap', 'set-operator', 'set-capture', 'set-runtime-password'] as const
export type CommandName = (typeof READ_COMMANDS)[number] | (typeof WRITE_COMMANDS)[number]

export interface Args {
  command: CommandName
  environment: 'local' | 'staging' | 'production'
  targetRecord: string
  commit?: string
  plan?: string
  operatorUserId?: string
  capabilities?: string[]
  disable: boolean
  capture?: boolean
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

// Options each command accepts besides --environment and --target-record. Anything else stops before
// any connection. There is no option that takes a URL, a password or an approval.
const ALLOWED: Record<CommandName, string[]> = {
  status: [], plan: [], verify: [],
  init: ['commit', 'plan'], migrate: ['commit', 'plan'],
  bootstrap: ['commit', 'operator-user-id', 'capabilities'],
  'set-operator': ['commit', 'operator-user-id', 'capabilities', 'disable'],
  'set-capture': ['commit', 'capture'],
  'set-runtime-password': ['commit'],
}

const fail = (code: string, option?: string): never => {
  throw new ControlSafeError(code, option ? { option } : {})
}

export function parseArgs(argv: string[]): Args {
  const [name, ...rest] = argv
  if (![...READ_COMMANDS, ...WRITE_COMMANDS].includes(name as CommandName)) fail('CONTROL_COMMAND_UNKNOWN')
  const command = name as CommandName
  const values = new Map<string, string>()
  for (const arg of rest) {
    const match = /^--([a-z-]+)(?:=(.*))?$/.exec(arg)
    if (!match) fail('CONTROL_ARGUMENT_UNKNOWN')
    const [, key, value] = match!
    if (!['environment', 'target-record', ...ALLOWED[command]].includes(key)) fail('CONTROL_ARGUMENT_UNKNOWN')
    if (values.has(key)) fail('CONTROL_ARGUMENT_REPEATED', key)
    if (key === 'disable' ? value !== undefined : !value) fail('CONTROL_ARGUMENT_INVALID', key)
    values.set(key, value ?? '')
  }
  const environment = values.get('environment')
  if (environment !== 'local' && environment !== 'staging' && environment !== 'production') fail('CONTROL_ENVIRONMENT_UNKNOWN')
  const targetRecord = values.get('target-record') ?? fail('CONTROL_ARGUMENT_REQUIRED', 'target-record')
  const args: Args = { command, environment: environment as Args['environment'], targetRecord, disable: values.has('disable') }

  const commit = values.get('commit')
  if (commit !== undefined) {
    if (!/^[0-9a-f]{40}$/.test(commit)) fail('CONTROL_ARGUMENT_INVALID', 'commit')
    args.commit = commit
  }
  const plan = values.get('plan')
  if (plan !== undefined) {
    if (!/^[0-9a-f]{64}$/.test(plan)) fail('CONTROL_ARGUMENT_INVALID', 'plan')
    args.plan = plan
  }
  if (command === 'init' || command === 'migrate') {
    if (!args.plan) fail('CONTROL_ARGUMENT_REQUIRED', 'plan')
  }

  if (command === 'bootstrap' || command === 'set-operator') {
    const user = values.get('operator-user-id') ?? fail('CONTROL_ARGUMENT_REQUIRED', 'operator-user-id')
    if (!UUID.test(user)) fail('CONTROL_ARGUMENT_INVALID', 'operator-user-id')
    args.operatorUserId = user
    const raw = values.get('capabilities')
    if (raw === undefined) {
      if (command === 'bootstrap' || !args.disable) fail('CONTROL_ARGUMENT_REQUIRED', 'capabilities')
      args.capabilities = []
    } else {
      const list = raw.split(',')
      if (list.some((c) => !['view', 'capture', 'devices'].includes(c)) || new Set(list).size !== list.length)
        fail('CONTROL_ARGUMENT_INVALID', 'capabilities')
      args.capabilities = list
    }
  }
  if (command === 'set-capture') {
    const value = values.get('capture') ?? fail('CONTROL_ARGUMENT_REQUIRED', 'capture')
    if (value !== 'enabled' && value !== 'disabled') fail('CONTROL_ARGUMENT_INVALID', 'capture')
    args.capture = value === 'enabled'
  }
  return args
}
