#!/usr/bin/env python3
"""Owned task/TLS client and server gate; no external endpoint or downloads."""
import argparse, contextlib, hashlib, json, os, pathlib, select, signal
import shutil, subprocess, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
p = argparse.ArgumentParser()
p.add_argument('--odin', required=True)
p.add_argument('--go', required=True)
p.add_argument('--go-root', required=True)
p.add_argument('--sanitize', choices=['address', 'thread'])
p.add_argument('--clang-dir')
p.add_argument('--counts', default='1,16,256')
p.add_argument('--repetitions', type=int, default=1)
p.add_argument('--report', required=True)
a = p.parse_args()
counts = [int(n) for n in a.counts.split(',')]
assert counts and all(1 <= n <= 256 for n in counts)
assert 1 <= a.repetitions <= 7
runtime = HERE.parent.parent
adapter = HERE.parent
if not (runtime / 'runtime.odin').exists():
    runtime = HERE.parent.parent / 'src/async'
    adapter = HERE.parent.parent / 'src/async_connection'
assert (runtime / 'runtime.odin').exists() and (adapter / 'connection.odin').exists()
env = dict(os.environ)
env.update(GOROOT=a.go_root, GOTOOLCHAIN='local', GOPROXY='off', GOSUMDB='off', CGO_ENABLED='0')
if a.clang_dir:
    env['PATH'] = str(pathlib.Path(a.clang_dir).resolve()) + os.pathsep + env['PATH']
peer = HERE / 'testdata/peer'
credentials = peer / 'credentials'
report = {'passed': False, 'sanitizer': a.sanitize, 'commands': [], 'cells': [],
          'scope': 'owned loopback TLS13 client/server; no default-pin, foreign-runtime or production certification',
          'admission': 'all sockets admitted before concurrent TLS; server admission acknowledgements use process pipes',
          'source_hashes': {}}
for label, directory in [('runtime', runtime), ('adapter', adapter), ('tests', HERE)]:
    files = directory.glob('*.odin') if label != 'tests' else directory.rglob('*')
    for source in files:
        if source.is_file() and source.suffix not in ['.pyc']:
            report['source_hashes'][label + '/' + str(source.relative_to(directory))] = hashlib.sha256(source.read_bytes()).hexdigest()

def stop(process):
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
    try:
        return process.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        return process.communicate(timeout=10)

def run(command, timeout=120, stdin=None):
    command = [str(x) for x in command]
    item = {'command': command}
    report['commands'].append(item)
    process = subprocess.Popen(command, env=env, stdin=stdin, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, start_new_session=True)
    start = time.monotonic()
    try:
        out, err = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        out, err = stop(process)
        item.update(timeout=True, returncode=process.returncode, stdout=out, stderr=err)
        raise
    item.update(returncode=process.returncode, stdout=out, stderr=err,
                seconds=time.monotonic()-start)
    assert process.returncode == 0, (command, out, err)
    return out

@contextlib.contextmanager
def listener(command, prefix):
    process = subprocess.Popen([str(x) for x in command], env=env, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        assert select.select([process.stdout], [], [], 10)[0], 'peer readiness timeout'
        line = process.stdout.readline().strip()
        assert line.startswith(prefix), line
        yield process, line[len(prefix):]
    finally:
        stop(process)

def rows(out):
    result = [json.loads(line) for line in out.splitlines()]
    return result[:-1], result[-1]

def record(role, count, sessions, memory, **extra):
    assert len(sessions) == count and memory['memory_final'] == 0 and memory['workers'] == 4
    assert all(s['handshakes'] == s['closes'] == 1 and s['queue_hops'] == s['resumes']-1 for s in sessions)
    latency = sorted(s['elapsed_ns'] for s in sessions)
    cell = dict(role=role, connections=count, sessions=sessions, memory=memory,
                owners=sorted(set(s['owner'] for s in sessions)),
                p95_ns=latency[max(0, (95*count+99)//100-1)],
                p99_ns=latency[max(0, (99*count+99)//100-1)], passed=True, **extra)
    report['cells'].append(cell)
    print(role, count, extra.get('scenario', 'normal'), 'PASS', flush=True)

try:
    report['odin_version'] = run([a.odin, 'version']).strip()
    report['odin_sha256'] = hashlib.sha256(pathlib.Path(a.odin).read_bytes()).hexdigest()
    report['go_version'] = run([a.go, 'version']).strip()
    core = pathlib.Path(run([a.odin, 'root']).strip()) / 'core'
    report['core_sources'] = {}
    for directory in [core/'crypto/tls', core/'net']:
        for source in directory.rglob('*.odin'):
            report['core_sources'][str(source.relative_to(core))] = hashlib.sha256(source.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix='async-task-tls-') as tmp:
        temp = pathlib.Path(tmp)
        env['GOCACHE'] = os.environ.get('GOCACHE', '/tmp/webtools-task-tls-go-cache')
        client, server = temp/'odin-client', temp/'odin-server'
        go_server, go_client = temp/'go-server', temp/'go-client'
        flags = ['-warnings-as-errors', '-vet', '-vet-packages:async,connection,main', '-thread-count:1']
        flags += ['-sanitize:'+a.sanitize] if a.sanitize else ['-o:speed']
        for role, binary in [('client', client), ('server', server)]:
            run([a.odin, 'build', HERE/'testdata'/role, '-out:'+str(binary), *flags])
        run([a.go, 'build', '-o', go_server, peer/'server.go'])
        run([a.go, 'build', '-o', go_client, peer/'client.go'])
        report['binaries'] = {b.name: hashlib.sha256(b.read_bytes()).hexdigest()
                              for b in [client, server, go_server, go_client]}
        for repetition in range(a.repetitions):
            for count in counts:
                with listener([go_server, '-dir', credentials], '') as (_, endpoint):
                    assert endpoint.startswith('127.0.0.1:')
                    out = run([client, endpoint, count, 'admitted', 'normal'], 45)
                    sessions, memory = rows(out)
                    assert all(s['writes'] == 1 and s['reads'] >= 3 and s['buffered_reads'] == 1 for s in sessions)
                    record('client', count, sessions, memory, scenario='normal', repetition=repetition)
        for scenario in ['wrong-host', 'wrong-root', 'timeout', 'cancel', 'read-cancel']:
            command = [go_server, '-dir', credentials]
            if scenario in ['timeout', 'cancel']:
                command += ['-delay-ms', '100']
            if scenario == 'read-cancel':
                command += ['-split-headers']
            with listener(command, '') as (_, endpoint):
                assert endpoint.startswith('127.0.0.1:')
                sessions, memory = rows(run([client, endpoint, 1, 'admitted', scenario], 45))
                s = sessions[0]
                if scenario == 'read-cancel':
                    assert s['writes'] == 1 and s['read_cancels'] == 1 and 0 < s['partial_rx'] < 5
                else:
                    assert s['writes'] == s['reads'] == 0 and s['hs_error'] != 'None'
                if scenario == 'wrong-host': assert s['x509_error'] == 'Hostname_Mismatch'
                if scenario == 'wrong-root': assert s['x509_error'] == 'Unknown_Authority'
                if scenario == 'timeout': assert s['hs_error'] == s['request_error'] == 'Timeout'
                if scenario == 'cancel': assert s['request_error'] == 'Cancelled'
                record('client', 1, sessions, memory, scenario=scenario)
        for repetition in range(a.repetitions):
            for count in counts:
                command = [server, credentials/'pss-ec-chain.pem', credentials/'p256.pem', count]
                with listener(command, 'READY ') as (process, endpoint):
                    out = run([go_client, '-endpoint', endpoint, '-root', credentials/'pss-root.pem',
                               '-count', count, '-admission-stdin'], 45, stdin=process.stdout)
                    peer_result = json.loads(out)
                    assert peer_result['authenticated'] == peer_result['completed'] == count
                    assert peer_result['issuer_root_only']
                    server_out, server_err = process.communicate(timeout=15)
                    assert process.returncode == 0, server_out+server_err
                    sessions, memory = rows(server_out)
                    assert all(s['writes'] == 1 and s['reads'] > 0 and s['tls_final'] == 0 for s in sessions)
                    record('server', count, sessions, memory, repetition=repetition, server_stderr=server_err)
    report['passed'] = True
finally:
    pathlib.Path(a.report).write_text(json.dumps(report, indent=2)+'\n')
