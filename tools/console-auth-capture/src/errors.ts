export class CaptureError extends Error {
  readonly code: string
  constructor(code: string) {
    super(code)
    this.name = 'CaptureError'
    this.code = /^CAPTURE_[A-Z_]+$/.test(code) ? code : 'CAPTURE_FAILED'
  }
}
export function requireCapture(value: unknown, code: string): asserts value {
  if (!value) throw new CaptureError(code)
}
// No cause, input, driver error, child output or dynamic object name leaves this boundary.
export const safeCode = (error: unknown): string =>
  error instanceof CaptureError ? error.code : 'CAPTURE_FAILED'
