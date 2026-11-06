#!/usr/bin/env python3
"""Verify that this folder works as a copied project dependency; no benchmark imports."""
import concurrent.futures,hashlib,json,os,select,shutil,signal,socket,subprocess,tempfile,time
from pathlib import Path

LIB=Path(__file__).resolve().parents[1]
ODIN=os.environ.get('ODIN','odin')

def recv_exact(conn,n):
 out=bytearray()
 while len(out)<n:
  part=conn.recv(n-len(out))
  assert part,'unexpected EOF'
  out.extend(part)
 return bytes(out)

def main():
 checks=[]
 with tempfile.TemporaryDirectory(prefix='odin-async-project-') as work:
  project=Path(work);dependency=project/'deps/async'
  shutil.copytree(LIB,dependency,ignore=shutil.ignore_patterns('__pycache__','*.bin','*.dSYM'))
  (project/'main.odin').write_text('''package main
import async "deps/async"
Job :: struct { count:int }
advance :: proc(p:rawptr)->async.Resume_Result {
 job:=cast(^Job)p
 job.count+=1
 return .Yield if job.count<100 else .Done
}
main :: proc() {
 rt:async.Runtime
 assert(async.init(&rt,{workers=2,task_capacity=1,io_capacity=0}).kind==.None)
 defer async.destroy(&rt)
 job:Job
 task:=async.Task{data=&job,resume=advance}
 assert(async.spawn(&rt,&task).kind==.None)
 assert(async.start(&rt).kind==.None)
 assert(async.wait_idle(&rt).kind==.None)
 assert(job.count==100)
 assert(async.unregister(&rt,&task).kind==.None)
 async.shutdown(&rt)
 assert(async.join(&rt).kind==.None)
}
''')
  for args in [[ODIN,'run',str(project),'-out:'+str(project/'jobs')],[ODIN,'build',str(dependency/'examples/echo'),'-o:speed','-out:'+str(project/'echo')]]:
   p=subprocess.run(args,capture_output=True,text=True,timeout=30)
   assert p.returncode==0,p.stdout+p.stderr
  checks.append('copied dependency imports through deps/async and executes CPU tasks')
  checks.append('vendored TCP example builds with relative imports and standard collections only')
  proc=subprocess.Popen([str(project/'echo')],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
  try:
   ready,_,_=select.select([proc.stdout],[],[],5);assert ready,'example readiness timeout'
   line=proc.stdout.readline().decode().strip();assert line.startswith('ready '),line
   port=int(line.split()[1])
   def echo(i):
    payload=bytes((i+j)&255 for j in range(12000+i))
    with socket.create_connection(('127.0.0.1',port),timeout=5) as conn:
     conn.sendall(payload[:3]);conn.sendall(payload[3:])
     assert recv_exact(conn,len(payload))==payload
   with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:list(executor.map(echo,range(32)))
   checks.append('32 real clients receive exact fragmented 12 KiB+ byte streams')
   held=socket.create_connection(('127.0.0.1',port),timeout=5)
   stdout,stderr=proc.communicate(input=b'\n',timeout=5)
   assert proc.returncode==0,(proc.returncode,stdout.decode(),stderr.decode())
   assert held.recv(1)==b'','shutdown did not close suspended connection'
   held.close()
   checks.append('controller shutdown closes a suspended client and joins every worker')
  finally:
   if proc.poll() is None:
    os.killpg(proc.pid,signal.SIGTERM)
    try:proc.wait(timeout=2)
    except subprocess.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait(timeout=2)
 result=dict(valid=True,checks=checks,library_path=str(LIB),compiler=ODIN)
 print(json.dumps(result,indent=2))
if __name__=='__main__':main()
