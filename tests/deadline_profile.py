#!/usr/bin/env python3
"""Reproducible local reactor deadline diagnostic; not HTTP request latency.

Copy production sources into an isolated test package, add a private-state
fixture and run three repetitions of sparse/dense future waits after reserve.
No public library API or automatic package test imports this diagnostic fixture.
"""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import tempfile

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--odin',required=True,type=Path)
parser.add_argument('--package-root',type=Path,default=Path(__file__).resolve().parents[1])
parser.add_argument('--report',required=True,type=Path)
args=parser.parse_args()
compiler=args.odin.resolve();source=args.package_root.resolve();report=args.report.resolve()
report.parent.mkdir(parents=True,exist_ok=True)
fixture=Path(__file__).resolve().parent/'testdata/deadline_profile/fixture.odin.txt'
provenance={path.name:hashlib.sha256(path.read_bytes()).hexdigest() for path in source.glob('*.odin') if not path.name.endswith('_test.odin')}
with tempfile.TemporaryDirectory(prefix='deadline-profile-',dir=report.parent) as temporary:
    package=Path(temporary)/'async';package.mkdir()
    for name in provenance:shutil.copy2(source/name,package/name)
    shutil.copy2(fixture,package/'deadline_profile_test.odin')
    binary=Path(temporary)/'profile'
    subprocess.run([str(compiler),'build',str(package),'-build-mode:test','-o:speed','-warnings-as-errors',
                    '-define:ODIN_TEST_THREADS=1','-define:ODIN_TEST_NAMES=async.deadline_growth_profile','-out:'+str(binary)],check=True)
    command=[str(binary)]
    if platform.system()=='Darwin':command=['/usr/bin/time','-l',*command]
    completed=subprocess.run(command,capture_output=True,text=True,check=True,timeout=60)
    report.with_suffix('.stdout.log').write_text(completed.stdout)
    report.with_suffix('.stderr.log').write_text(completed.stderr)
rows=[]
churn=[]
for line in completed.stdout.splitlines():
    if line.startswith('TIMER '):rows.append({key:int(value) for key,value in re.findall(r'(\w+)=(\d+)',line)})
    if line.startswith('CHURN '):churn.append({key:int(value) for key,value in re.findall(r'(\w+)=(\d+)',line)})
assert len(rows)==36,len(rows)
medians=[]
for capacity,active in sorted({(row['capacity'],row['active']) for row in rows}):
    cell=[row for row in rows if row['capacity']==capacity and row['active']==active]
    assert len(cell)==3
    medians.append(dict(capacity=capacity,active=active,**{key:statistics.median(row[key] for row in cell) for key in ['p50_ns','p95_ns','p99_ns','mean_ns']}))
result=dict(platform=platform.platform(),compiler=str(compiler),compiler_sha256=hashlib.sha256(compiler.read_bytes()).hexdigest(),
            compiler_version=subprocess.check_output([str(compiler),'version'],text=True).strip(),source=str(source),source_sha256=provenance,
            caveats='Synthetic future waits on owned reactor; timed region includes blocking poll with owned wake; no HTTP/server-throughput or production-memory claim. Raw Darwin time resource output, if available, is in stderr log.',rows=rows,medians=medians,arm_clear_churn=churn)
report.write_text(json.dumps(result,indent=2)+'\n')
print(f'{len(rows)} measured rows saved to {report}')
