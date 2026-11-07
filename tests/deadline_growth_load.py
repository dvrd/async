#!/usr/bin/env python3
"""Local TCP round-trip diagnostic across runtime growth and load drain.

This uses a fixed four-byte request/response, two server workers and one Python
asyncio client process. It is not an HTTP/Go/Tokio comparison or a capacity SLO.
The client and server share a host, so high-connection measurements can be client
limited. All sockets and subprocesses belong to this invocation.
"""
import argparse
import asyncio
import hashlib
import json
import math
from pathlib import Path
import platform
import queue
import resource
import shutil
import subprocess
import tempfile
import threading
import time


def percentile(values, fraction):
    return sorted(values)[min(len(values)-1, math.ceil(len(values)*fraction)-1)]


def prepare_package(source, destination, fixture):
    destination.mkdir()
    for path in source.glob('*.odin'):
        if not path.name.endswith('_test.odin'):
            shutil.copy2(path, destination/path.name)
    output=destination/'tests/testdata/deadline_load'
    output.mkdir(parents=True)
    shutil.copy2(fixture/'main.odin',output/'main.odin')
    return output


class Server:
    def __init__(self,binary,error_path):
        self.errors=error_path.open('w+')
        self.process=subprocess.Popen([str(binary)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                      stderr=self.errors,start_new_session=True)
        self.lines=queue.Queue()
        def read():
            for line in self.process.stdout:
                self.lines.put(line.decode().strip())
        self.reader=threading.Thread(target=read,daemon=True)
        self.reader.start()
        self.stopped=False
        try:
            self.port=int(self.line('ready ').split()[1])
        except BaseException:
            if self.process.poll() is None:self.process.kill()
            self.process.wait(timeout=5);self.reader.join(timeout=2)
            self.process.stdin.close();self.process.stdout.close();self.errors.close()
            self.stopped=True
            raise
    def line(self,prefix):
        line=self.lines.get(timeout=15)
        assert line.startswith(prefix),(prefix,line)
        return line
    def state(self,command=b'p'):
        self.process.stdin.write(command)
        self.process.stdin.flush()
        words=self.line('state ').split()
        return dict(task_capacity=int(words[1]),io_capacity=int(words[2]),live=int(words[3]))
    def rss(self):
        completed=subprocess.run(['ps','-o','rss=','-p',str(self.process.pid)],capture_output=True,text=True,check=True)
        return int(completed.stdout.strip())*1024
    def finish(self):
        if self.stopped:return
        try:
            self.process.stdin.write(b's');self.process.stdin.flush()
            self.line('stopped')
            assert self.process.wait(timeout=15)==0
            self.reader.join(timeout=2)
            self.errors.seek(0)
            errors=self.errors.read()
            assert not errors,errors
        finally:
            if self.process.poll() is None:
                self.process.kill();self.process.wait(timeout=5)
            self.process.stdin.close();self.process.stdout.close();self.errors.close()
            self.stopped=True


async def wait_live(server,count):
    end=time.monotonic()+10
    while time.monotonic()<end:
        state=server.state()
        if state['live']==count:return state
        await asyncio.sleep(.01)
    raise AssertionError(('live connections did not settle',count,state))


async def round_trips(peers,iterations):
    samples=[]
    async def exchange(reader,writer):
        local=[]
        for _ in range(iterations):
            began=time.perf_counter_ns()
            writer.write(b'ping');await writer.drain()
            assert await reader.readexactly(4)==b'pong'
            local.append(time.perf_counter_ns()-began)
        samples.extend(local)
    began=time.perf_counter_ns()
    await asyncio.wait_for(asyncio.gather(*(exchange(*peer) for peer in peers)),timeout=30)
    elapsed=time.perf_counter_ns()-began
    return dict(requests=len(samples),elapsed_ns=elapsed,requests_per_second=len(samples)*1e9/elapsed,
                p50_ns=percentile(samples,.5),p95_ns=percentile(samples,.95),p99_ns=percentile(samples,.99))


async def close_peer(peer):
    reader,writer=peer
    # Server is the active closer: client ephemeral ports do not accumulate
    # TIME_WAIT across repeated local diagnostic cycles. Not in timed regions.
    try:
        writer.write(b'quit');await writer.drain()
        assert await asyncio.wait_for(reader.read(1),timeout=10)==b''
    finally:
        writer.close()
        await writer.wait_closed()


async def cycle(binary,mode,repetition,loads,report_path,report):
    server=Server(binary,report_path.parent/f'{mode}-{repetition}-server.stderr')
    peers=[]
    async def save(phase):
        await round_trips(peers,1)
        measured=await round_trips(peers,max(8,math.ceil(2048/len(peers))))
        state=await wait_live(server,len(peers))
        row=dict(mode=mode,repetition=repetition,phase=phase,connections=len(peers),
                 server_rss_bytes=server.rss(),**state,**measured)
        report['rows'].append(row)
        report_path.write_text(json.dumps(report,indent=2)+'\n')
    try:
        peers.append(await asyncio.open_connection('127.0.0.1',server.port))
        await wait_live(server,1)
        await save('before_growth')
        state=server.state(b'g')
        assert state['io_capacity']==65537 and state['task_capacity']==65540,state
        for target in loads:
            while len(peers)<target:
                batch=min(64,target-len(peers))
                peers.extend(await asyncio.gather(*(asyncio.open_connection('127.0.0.1',server.port) for _ in range(batch))))
                # Connection establishment is outside the timed region. Pace
                # batches until accepted; this is not a backlog saturation test.
                await wait_live(server,len(peers))
            await wait_live(server,target)
            await save('after_growth')
        remaining=peers[1:];peers=peers[:1]
        await asyncio.wait_for(asyncio.gather(*(close_peer(peer) for peer in remaining)),timeout=15)
        await wait_live(server,1)
        await save('after_load_drain')
        await close_peer(peers[0]);peers=[]
        state=await wait_live(server,0)
        assert state['io_capacity']==65537
    finally:
        if peers:
            await asyncio.gather(*(close_peer(peer) for peer in peers),return_exceptions=True)
        server.finish()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--odin',required=True,type=Path)
    parser.add_argument('--baseline',required=True,type=Path)
    parser.add_argument('--candidate',type=Path,default=Path(__file__).resolve().parents[1])
    parser.add_argument('--report',required=True,type=Path)
    parser.add_argument('--loads',nargs='+',type=int,default=[1,16,128,1024,4096])
    parser.add_argument('--repetitions',type=int,default=3)
    args=parser.parse_args()
    assert args.repetitions>=3
    assert args.loads==sorted(set(args.loads)) and args.loads[0]==1 and args.loads[-1]<=4096
    soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE)
    required=args.loads[-1]+128
    if soft<required:
        assert hard==resource.RLIM_INFINITY or hard>=required,('owned process descriptor limit',soft,hard,required)
        resource.setrlimit(resource.RLIMIT_NOFILE,(required,hard))
    args.report=args.report.resolve();args.report.parent.mkdir(parents=True,exist_ok=True)
    compiler=args.odin.resolve()
    report=dict(platform=platform.platform(),compiler=str(compiler),compiler_sha256=hashlib.sha256(compiler.read_bytes()).hexdigest(),
                compiler_version=subprocess.check_output([str(compiler),'version'],text=True).strip(),workers=2,repetitions=args.repetitions,complete=False,
                caveats='4-byte TCP ping/pong, not HTTP; Python client shares host; warm runs, no production/load-capacity claim; RSS is sampled current server RSS from ps, not heap ownership or peak RSS.',rows=[])
    args.report.write_text(json.dumps(report,indent=2)+'\n')
    fixture=Path(__file__).resolve().parent/'testdata/deadline_load'
    with tempfile.TemporaryDirectory(prefix='deadline-load-',dir=args.report.parent) as temporary:
        work=Path(temporary);binaries={}
        for name,source in [('baseline',args.baseline.resolve()),('candidate',args.candidate.resolve())]:
            entry=prepare_package(source,work/name,fixture)
            binary=work/(name+'.bin')
            subprocess.run([str(compiler),'build',str(entry),'-o:speed','-warnings-as-errors','-out:'+str(binary)],check=True)
            binaries[name]=binary
        for repetition in range(args.repetitions):
            modes=['baseline','candidate'] if repetition%2==0 else ['candidate','baseline']
            for mode in modes:asyncio.run(cycle(binaries[mode],mode,repetition,args.loads,args.report,report))
    assert len(report['rows'])==2*args.repetitions*(len(args.loads)+2)
    report['complete']=True
    args.report.write_text(json.dumps(report,indent=2)+'\n')
    print(f'{len(report["rows"])} measured rows saved to {args.report}')

if __name__=='__main__':main()
