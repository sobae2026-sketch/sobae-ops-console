// Hidden input from an interactive terminal. There is no argument or file alternative.
import { ControlSafeError } from './errors.ts'

export function askHidden(label: string): Promise<string> {
  const { stdin, stdout } = process
  if (!stdin.isTTY || !stdout.isTTY) return Promise.reject(new ControlSafeError('CONTROL_TERMINAL_REQUIRED'))
  stdout.write(label)
  stdin.setRawMode(true)
  stdin.setEncoding('utf8')
  stdin.resume()
  return new Promise((resolve, reject) => {
    let value = ''
    const done = (error?: Error) => {
      stdin.off('data', onData)
      stdin.setRawMode(false)
      stdin.pause()
      stdout.write('\n')
      if (error) reject(error)
      else resolve(value)
    }
    const onData = (chunk: string) => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n') return done()
        if (ch === '\u0003' || ch === '\u0004') return done(new ControlSafeError('CONTROL_ABORTED'))
        value = ch === '\u007f' || ch === '\b' ? value.slice(0, -1) : value + ch
      }
    }
    stdin.on('data', onData)
  })
}
