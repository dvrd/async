import pathlib,os,subprocess,tarfile,io,json,hashlib,re,statistics
from owned import run
repo=pathlib.Path('/Users/kakurega/dev/oss/Odin/shared/.webtools-worktrees/async-poll-budget');e=pathlib.Path('/tmp/webtools-async-poll-budget-20261115');identity=json.loads((e/'identity.json').read_text());sdk=pathlib.Path(identity['sdk']);env={k:os.environ[k] for k in ('PATH','TMPDIR','HOME','LANG','LC_ALL') if k in os.environ};env.update(ODIN_ROOT=str(sdk),PYTHONDONTWRITEBYTECODE='1')
base='2f0c379084de9f3b7aa729fd3717b1329ecca4cd';archive=subprocess.check_output(['git','-C',str(repo),'archive',base]);pairs=e/'paired';pairs.mkdir();source_maps={}
for label in ('baseline','candidate'):
 root=pairs/label/'shared/async';root.mkdir(parents=True)
 with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
  for m in tar.getmembers():assert not pathlib.PurePosixPath(m.name).is_absolute() and '..' not in pathlib.PurePosixPath(m.name).parts and (m.isfile() or m.isdir())
  tar.extractall(root,filter='data')
 (root/'poll_budget_test.odin').write_bytes((repo/'poll_budget_test.odin').read_bytes());(root/'benchmark_test.odin').write_bytes((e/'benchmark_test.odin.txt').read_bytes())
 if label=='candidate':(root/'scheduler.odin').write_bytes((repo/'scheduler.odin').read_bytes())
 source_maps[label]={str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}
assert set(source_maps['baseline'])==set(source_maps['candidate'])
assert [n for n in source_maps['baseline'] if source_maps['baseline'][n]!=source_maps['candidate'][n]]==['scheduler.odin']
(e/'paired-source-maps.json').write_text(json.dumps(source_maps,indent=2)+'\n');builds=[];samples=[]
for mode in ('none','address'):
 for driver in (False,True):
  for label in ('baseline','candidate'):
   name=label+'-'+mode+('-driver' if driver else '-cpu');root=pairs/label/'shared/async';binary=e/(name+'-bench')
   cmd=[str(sdk/'odin'),'test',str(root),'-warnings-as-errors','-vet','-thread-count:1','-define:ODIN_TEST_THREADS=1','-define:ODIN_TEST_NAMES=poll_profile','-define:POLL_PROFILE_DRIVER='+str(driver).lower(),'-keep-executable','-out:'+str(binary)]
   if mode!='none':cmd+=['-sanitize:'+mode]
   row=run(cmd,env,e/(name+'-warmup.log'),60);row.update(mode=mode,driver=driver,label=label,binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest());builds.append(row);print('build',name,row['returncode'],flush=True)
   assert row['returncode']==0 and not row['timed_out'] and not row['leaked_descendants']
# Predeclared3pairs/cell; reverse each second pair, no adaptive repeats.
for mode in ('none','address'):
 for driver in (False,True):
  for pair in range(3):
   for label in (('baseline','candidate') if pair%2==0 else ('candidate','baseline')):
    name=label+'-'+mode+('-driver' if driver else '-cpu');path=e/(name+'-sample'+str(pair)+'.log');row=run([str(e/(name+'-bench'))],env,path,15);text=path.read_text();m=re.search(r'POLL_PROFILE driver=(true|false) calls=(\d+) polls=(\d+) elapsed_ns=(\d+) done=(\d+)',text);assert m,text[-1500:]
    values=dict(driver=m[1]=='true',calls=int(m[2]),polls=int(m[3]),elapsed_ns=int(m[4]),done=int(m[5]));assert values['driver']==driver and values['calls']==200000 and values['done']==1 and (values['polls']>0)==driver
    assert row['returncode']==0 and not row['timed_out'] and not row['leaked_descendants'] and '[ERROR]' not in text and '[FATAL]' not in text
    row.update(label=label,mode=mode,pair=pair,load_average=os.getloadavg(),**values);samples.append(row);(e/'benchmark-partial.json').write_text(json.dumps(dict(base=base,builds=builds,samples=samples),indent=2)+'\n');print('sample',name,pair,values['elapsed_ns'],flush=True)
summary=[]
for mode in ('none','address'):
 for driver in (False,True):
  a=[s['elapsed_ns'] for s in samples if s['label']=='baseline' and s['mode']==mode and s['driver']==driver];b=[s['elapsed_ns'] for s in samples if s['label']=='candidate' and s['mode']==mode and s['driver']==driver]
  summary.append(dict(mode=mode,driver=driver,baseline_ns=a,candidate_ns=b,baseline_median_ns=statistics.median(a),candidate_median_ns=statistics.median(b),median_ratio=statistics.median(b)/statistics.median(a)))
for label,expected in source_maps.items():
 root=pairs/label/'shared/async';assert expected=={str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}
result=dict(base=base,callbacks=200000,pairs=3,build_warmups=8,retained_runs=24,compiler_sha256=identity['compiler_sha256'],sdk_manifest_sha256=identity['manifest_sha256'],source_delta=['scheduler.odin'],source_copies_unchanged=True,environment_names=sorted(env),builds=builds,samples=samples,summary=summary,limits=['Darwin arm64 default compile, synthetic dispatch-only; no HTTP/SLO/Linux claim','One build invocation per cell is a warmup only; retained timing uses fixed3pairs','Shadow agent released compile window; host load recorded, not exclusive-host qualification'])
(e/'benchmark.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(summary,indent=2))
