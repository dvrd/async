#!/usr/bin/env python3
"""Physical-copy request-cap and existing transport regressions on owned sockets."""
import argparse,hashlib,json,os,pathlib,re,shutil,subprocess,tempfile,time
p=argparse.ArgumentParser();p.add_argument('--odin',required=True);p.add_argument('--sanitizers',nargs='+',choices=['address','thread'],default=['address','thread']);p.add_argument('--report',required=True);a=p.parse_args()
source=pathlib.Path(__file__).resolve().parents[2];compiler=pathlib.Path(a.odin).resolve();report=pathlib.Path(a.report).resolve();report.parent.mkdir(parents=True,exist_ok=True)
sha=lambda f:hashlib.sha256(f.read_bytes()).hexdigest()
def manifest(root):
 return {str(f.relative_to(root)):sha(f) for f in sorted(root.rglob('*')) if f.is_file() and '.git' not in f.parts and '__pycache__' not in f.parts and f.suffix in {'.odin','.py','.go','.pem'}}
before=manifest(source);work=pathlib.Path(tempfile.mkdtemp(prefix='surf101-budget-'));copy=work/'shared/async';shutil.copytree(source,copy,ignore=shutil.ignore_patterns('.git','__pycache__'))
assert manifest(copy)==before
std={str(f.relative_to(compiler.parent)):sha(f) for tree in ['core','base'] for f in sorted((compiler.parent/tree).rglob('*.odin'))}
env=dict(os.environ);env['PATH']='/opt/homebrew/opt/llvm@22/bin'+os.pathsep+env['PATH']
r={'passed':False,'scope':'Request-cap prerequisite and raw adapter socket regressions; not Surf TLS session/pool integration or cross-platform certification','source_root':str(source),'physical_copy':str(copy),'source_sha256':before,'compiler':{'path':str(compiler),'sha256':sha(compiler),'version':subprocess.check_output([compiler,'version'],text=True).strip()},'stdlib_sha256':std,'cells':[],'sanitizers':a.sanitizers}
try:
 for sanitizer in a.sanitizers:
  for package,count in [('connection',2),('connection/tests',5)]:
   label=sanitizer+'-'+package.replace('/','-');binary=work/label
   command=([str(compiler),'test',str(copy/package)] if package.endswith('/tests') else
            ['python3',str(copy/'tests/run.py'),'--odin',str(compiler),'--package','connection',
             '--internal-only','--'])+['-sanitize:'+sanitizer,'-define:ODIN_TEST_THREADS=1',
                                    '-keep-executable','-out:'+str(binary)]
   start=time.monotonic();result=subprocess.run(command,env=env,text=True,capture_output=True,timeout=60)
   log=report.parent/(label+'.log');log.write_text(result.stdout+result.stderr)
   cell={'command':command,'returncode':result.returncode,'seconds':time.monotonic()-start,'log':str(log),'log_sha256':sha(log)};r['cells'].append(cell)
   matches=re.findall(r'Finished (\d+) tests? in ',log.read_text());assert result.returncode==0,(label,log)
   assert matches==[str(count)] and any(text in log.read_text() for text in ['test was successful','tests were successful']),(label,matches,log)
   assert '+++ leak' not in log.read_text() and '+++ bad free' not in log.read_text()
   cell.update(tests=count,binary_sha256=sha(binary))
 assert before==manifest(source)==manifest(copy),'source changed during tests'
 assert sha(compiler)==r['compiler']['sha256']
 assert std=={str(f.relative_to(compiler.parent)):sha(f) for tree in ['core','base'] for f in sorted((compiler.parent/tree).rglob('*.odin'))}
 r['passed']=True
finally:
 report.write_text(json.dumps(r,indent=2)+'\n')
print(json.dumps({'passed':True,'cells':len(r['cells']),'report':str(report)}))
