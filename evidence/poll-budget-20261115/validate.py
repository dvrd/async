import pathlib,subprocess,os,json,re,time,hashlib
from owned import run
repo=pathlib.Path('/Users/kakurega/dev/oss/Odin/shared/.webtools-worktrees/async-poll-budget');e=pathlib.Path('/tmp/webtools-async-poll-budget-20261115');identity=json.loads((e/'identity.json').read_text());sdk=pathlib.Path(identity['sdk']);env=dict(os.environ,ODIN_ROOT=str(sdk));shared=e/'shared';shared.mkdir(exist_ok=True)
canonical=repo.parent.parent
for path in canonical.iterdir():
 if path.is_dir() and not path.name.startswith('.'):
  destination=shared/path.name
  if not destination.exists():destination.symlink_to(repo if path.name=='async' else path,target_is_directory=True)
assert not (shared/'async').is_symlink()
restricted=e/'private-none.log'
if restricted.exists() and not (e/'private-none-restricted-bind.log').exists():restricted.rename(e/'private-none-restricted-bind.log')
saba=e/'consumer-shared/saba'
files=['https80_lifecycle_test.odin','https80_transport_test.odin','keep_alive_test.odin','drain_test.odin']
names=[]
for name in files:names+=re.findall(r'@\(test\)\s*(\w+)\s*::\s*proc', (saba/'core'/name).read_text())
rows=[r for r in json.loads((e/'checks-first-setup-failure.json').read_text()) if r['returncode']==0]
finished={(r['label'],r['mode']) for r in rows}
for mode in ('none','address','thread'):
 for label,path,selected in [('private',repo,None),('public',repo/'tests',None),('bridge-private',repo/'connection',None),('bridge-public',repo/'connection/tests',None),('saba-facade',saba,None),('saba-core-selected',saba/'core',names)]:
  if (label,mode) in finished:continue
  name=label+'-'+mode;cmd=[str(sdk/'odin'),'test',str(path),'-warnings-as-errors','-vet','-thread-count:1','-define:ODIN_TEST_THREADS=1','-collection:shared='+str(e/'consumer-shared'),'-out:'+str(e/name)]
  if mode!='none':cmd+=['-sanitize:'+mode]
  if selected:cmd+=['-define:ODIN_TEST_NAMES='+','.join(selected)]
  log=e/(name+'.log');row=run(cmd,env,log,120);rows.append(dict(label=label,mode=mode,**row,log=log.name,log_sha256=hashlib.sha256(log.read_bytes()).hexdigest()))
  (e/'checks.json').write_text(json.dumps(rows,indent=2)+'\n');print(name,row['returncode'],row['timed_out'],row['leaked_descendants'],flush=True)
  if row['returncode'] or row['timed_out'] or row['leaked_descendants']:print(log.read_text()[-2000:],flush=True);raise SystemExit(1)
