export class RestoreError extends Error {
  readonly code:string
  constructor(code:string,readonly directory?:string){super(code);this.name='RestoreError';this.code=/^RESTORE_[A-Z_]+$/.test(code)?code:'RESTORE_FAILED'}
}
export function need(value:unknown,code:string):asserts value {if(!value)throw new RestoreError(code)}
export const safeCode=(e:unknown)=>e instanceof RestoreError?e.code:'RESTORE_FAILED'
