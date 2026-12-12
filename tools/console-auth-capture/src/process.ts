import { spawn } from 'node:child_process'
import { CaptureError } from './errors.ts'
export async function runProcess(exe: string, args: string[], env: NodeJS.ProcessEnv,
  options: { signal?: AbortSignal; timeout?: number; maxOutput?: number } = {}): Promise<Buffer> {
  if(options.signal?.aborted)throw new CaptureError('CAPTURE_CANCELLED')
  return new Promise((yes,no)=>{
    const child=spawn(exe,args,{shell:false,windowsHide:true,env,stdio:['ignore','pipe','pipe']})
    let bytes=0,stderr=false,failure:CaptureError|undefined
    const chunks:Buffer[]=[]
    const terminate=(error:CaptureError)=>{
      if(failure)return
      failure=error
      // Never release callers' resources before the OS confirms this child has closed.
      child.kill('SIGKILL')
    }
    const abort=()=>terminate(new CaptureError('CAPTURE_CANCELLED'))
    const timer=setTimeout(()=>terminate(new CaptureError('CAPTURE_PROCESS_TIMEOUT')),options.timeout??15*60*1000)
    child.on('error',()=>{failure??=new CaptureError('CAPTURE_PROCESS_START_FAILED')})
    child.stdout.on('data',(b:Buffer)=>{
      if(failure)return
      bytes+=b.length
      if(bytes>(options.maxOutput??16*1024*1024))terminate(new CaptureError('CAPTURE_PROCESS_OUTPUT_LIMIT'))
      else chunks.push(b)
    })
    // Credentials or data in stderr are never retained.
    child.stderr.on('data',()=>{stderr=true})
    child.on('close',code=>{
      clearTimeout(timer)
      options.signal?.removeEventListener('abort',abort)
      if(failure)no(failure)
      else if(code!==0||stderr)no(new CaptureError('CAPTURE_PROCESS_FAILED'))
      else yes(Buffer.concat(chunks))
    })
    options.signal?.addEventListener('abort',abort,{once:true})
    if(options.signal?.aborted)abort()
  })
}
export function minimalEnvironment(temp: string, source: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const e: NodeJS.ProcessEnv={}
  for(const key of ['SystemRoot','WINDIR','ComSpec','PATH','PATHEXT'])if(source[key])e[key]=source[key]
  e.TEMP=temp;e.TMP=temp
  return e
}
