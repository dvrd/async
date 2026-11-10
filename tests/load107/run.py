#!/usr/bin/env python3
"""Owned-loopback connection-load collection; never optimizes the runtime."""
import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import queue
import shutil
import subprocess
import sys
import threading
import time

from sampler import ProcessSampler


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


class Child:
    def __init__(self, command, directory, label):
        self.output = (directory / (label + '.stdout')).open('x')
        self.errors = (directory / (label + '.stderr')).open('x')
        self.process = subprocess.Popen(list(map(str, command)), stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=self.errors, text=True, bufsize=1,
            start_new_session=True)
        self.lines = queue.Queue()
        def read():
            try:
                for line in self.process.stdout:
                    self.output.write(line)
                    self.output.flush()
                    self.lines.put(line.rstrip('\n'))
            finally:
                self.lines.put(None)
        self.reader = threading.Thread(target=read, daemon=True)
        self.reader.start()

    def receive(self, prefix, timeout=15):
        line = self.lines.get(timeout=timeout)
        if line is None or not line.startswith(prefix + ' '):
            raise RuntimeError(f'expected {prefix}: {line!r}; PID {self.process.pid}')
        return json.loads(line[len(prefix) + 1:])

    def send(self, command):
        self.process.stdin.write(command + '\n')
        self.process.stdin.flush()

    def ask(self, command, prefix, timeout=15):
        self.send(command)
        return self.receive(prefix, timeout)

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        self.reader.join(timeout=2)
        self.process.stdin.close()
        self.process.stdout.close()
        self.output.close()
        self.errors.close()


def execute(command, directory, label, env=None, cwd=None):
    with (directory / (label + '.log')).open('x') as output:
        subprocess.run(list(map(str, command)), cwd=cwd, env=env, stdout=output,
            stderr=subprocess.STDOUT, timeout=240, check=True)


def build(args, directory):
    import tomllib
    source = Path(__file__).resolve().parent
    binaries = directory / 'bin'
    binaries.mkdir()
    env = dict(os.environ, ODIN_ROOT=str(args.core_root))
    env['PATH'] = '/opt/homebrew/opt/llvm@22/bin:' + env.get('PATH', '')
    execute([args.odin, 'build', source, '-o:speed', '-warnings-as-errors',
        '-collection:shared=' + str(args.shared_root), '-out:' + str(binaries/'odin')],
        directory, 'build-odin', env=env)
    for name in ('go_server', 'generator'):
        go_env = dict(os.environ, CGO_ENABLED='1' if name == 'go_server' else '0',
            CC='/usr/bin/clang', GOTOOLCHAIN='local', GOPROXY='off',
            GOCACHE='/tmp/load107-go-cache',GOFLAGS='')
        execute([args.go, 'build', '-o', binaries/name, 'main.go'], directory,
            'build-' + name, cwd=source/name, env=go_env)
    manifest = source/'tokio_server/Cargo.toml'
    metadata = tomllib.loads(manifest.read_text())
    execute([args.cargo, 'build', '--offline', '--release', '--locked',
        '--target', args.rust_host, '--manifest-path', manifest, '--target-dir', binaries/'rust'], directory,
        'build-tokio',env=dict(os.environ,RUSTC=str(args.rustc),
            RUSTFLAGS='',CARGO_ENCODED_RUSTFLAGS=''))
    return {'odin': binaries/'odin', 'go': binaries/'go_server',
        'tokio': binaries/'rust'/args.rust_host/'release'/metadata['package']['name'],
        'generator': binaries/'generator'}


def source_manifest(shared, core):
    result = {}
    suffixes = {'.odin', '.go', '.rs', '.py', '.md', '.toml', '.lock', '.mod', '.sum'}
    for module in ('async', 'http', 'ascii'):
        for path in sorted((shared/module).rglob('*')):
            if path.is_file() and path.suffix in suffixes and not any(
                part in {'target', '__pycache__', '.git', '.webtools-worktrees'}
                for part in path.relative_to(shared/module).parts):
                result[str(path)] = sha(path)
    for package in ('base', 'core'):
        for path in sorted((core/package).rglob('*')):
            if path.is_file() and path.suffix in {'.odin','.s','.S','.asm','.c','.h','.inc','.bin'}:
                result[str(path)] = sha(path)
    return result


def settled(state, runtime, connections):
    if state['active_connections'] != connections:
        return False
    if runtime == 'odin':
        return (state['registered_tasks'] == connections + 1 and
            state['retiring_tasks'] == 0 and state['io_reserved'] == connections + 1)
    return True


def run_host(args, binaries, directory, runtime, protocol, payload, workload,
             repetition, report):
    run_id = f'{protocol}-{payload}-{workload}-r{repetition}-{runtime}'
    folder = directory/run_id
    folder.mkdir()
    host = generator = sampler = None
    row = dict(id=run_id, runtime=runtime, protocol=protocol, payload=payload,
        workload=workload, repetition=repetition, cells=[])
    report['runs'].append(row)
    try:
        host = Child([binaries[runtime], '--protocol', protocol, '--payload', payload,
            '--workers', 2, '--capacity', 32], folder, 'host')
        row['ready'] = host.receive('ready')
        row['host_pid'] = host.process.pid
        generator = Child([binaries['generator'], '--port', row['ready']['port'],
            '--protocol', protocol, '--payload', payload], folder, 'generator')
        row['generator_ready'] = generator.receive('ready')
        row['generator_pid'] = generator.process.pid
        row['samples_path'] = str(folder/'samples.jsonl')
        sampler = ProcessSampler({'host': host.process.pid,
            'generator': generator.process.pid}, row['samples_path']).start()
        phases = [('low1', 1), ('below16', 16), ('at32', 32),
            ('above33', 33), ('above64', 64), ('drained_low1', 1)]
        for phase, count in phases:
            generator.ask(('drain ' if phase == 'drained_low1' else 'set ') + str(count),
                'connections')
            until = time.monotonic() + 10
            while True:
                before = host.ask('p', 'state')
                if settled(before, runtime, count):
                    break
                if time.monotonic() >= until:
                    raise RuntimeError(f'host active count did not settle: {before}')
                time.sleep(.02)
            requests = folder/(phase + '-requests.jsonl')
            cell = dict(phase=phase, connections=count, state_before=before,
                requests_path=str(requests), request_clock='go.monotonic_since_process_start_ns',
                boundary_method='python-command-to-measured-line')
            row['cells'].append(cell)
            command = dict(phase=phase, duration_ms=args.duration_ms,
                warmup_ms=args.warmup_ms, think_us=1000,
                mixed=workload == 'mixed', output=str(requests))
            cell['start_ns'] = time.monotonic_ns()
            generator.send('measure ' + json.dumps(command, separators=(',', ':')))
            cell['measurement_start_ack'] = generator.receive('measuring', timeout=15)
            cell['measurement_start_ack_ns'] = time.monotonic_ns()
            if phase == 'at32':
                time.sleep(min(500, args.duration_ms//2)/1000)
                began = time.monotonic_ns()
                growth = host.ask('g64', 'growth')
                growth.update(command_start_ns=began, command_end_ns=time.monotonic_ns())
                row['growth'] = growth
            measured = generator.receive('measured', timeout=args.duration_ms/1000 + 15)
            cell['end_ns'] = time.monotonic_ns()
            cell['generator_summary'] = measured
            cell['measurement_elapsed_ns'] = measured['elapsed_ns']
            cell['state_after'] = host.ask('p', 'state')
            cell['requests_sha256'] = sha(requests)
            save(args.report, report)
            print(run_id, phase, 'collected', flush=True)
            if measured.get('aborted') or measured.get('payload_error_count', 0):
                raise RuntimeError('generator aborted or detected corrupt payload; stopped collection')
            if measured.get('requests', 0) and measured.get('error_count', 0)/measured['requests'] > .1:
                raise RuntimeError('error rate exceeded 10%; stopped collection')
        generator.ask('drain 0', 'connections')
        until = time.monotonic()+10
        while not settled(host.ask('p', 'state'), runtime, 0):
            if time.monotonic() >= until:
                raise RuntimeError('connections failed to drain')
            time.sleep(.02)
        sampler.stop()
        sampler = None
        row['generator_stopped'] = generator.ask('stop', 'stopped')
        row['stopped'] = host.ask('s', 'stopped')
        for child in (generator, host):
            if child.process.wait(timeout=10) != 0:
                raise RuntimeError('owned child failed shutdown')
    finally:
        try:
            if sampler is not None:
                sampler.stop()
        finally:
            for child in (generator, host):
                if child is not None:
                    child.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--odin', required=True, type=Path)
    parser.add_argument('--core-root', required=True, type=Path)
    parser.add_argument('--shared-root', required=True, type=Path)
    parser.add_argument('--go', default='go')
    parser.add_argument('--cargo', default='cargo')
    parser.add_argument('--rustc', default='rustc')
    parser.add_argument('--report', required=True, type=Path)
    parser.add_argument('--repetitions', type=int, default=3)
    parser.add_argument('--duration-ms', type=int, default=2000)
    parser.add_argument('--warmup-ms', type=int, default=250)
    parser.add_argument('--smoke', action='store_true')
    parser.add_argument('--smoke-all', action='store_true', help='exercise every configuration without acceptance')
    args = parser.parse_args()
    args.report = args.report.resolve()
    args.shared_root = args.shared_root.resolve()
    args.core_root = args.core_root.resolve()
    assert not args.smoke_all or args.smoke, '--smoke-all requires --smoke'
    assert Path(__file__).resolve().parent.parents[1] == args.shared_root/'async', 'host source must belong to the declared shared root'
    assert args.smoke or (args.repetitions >= 3 and args.duration_ms >= 2000 and args.warmup_ms >= 250)
    assert not args.report.exists() and not args.report.parent.exists(), 'fresh evidence directory required'
    args.report.parent.mkdir(parents=True)
    directory = args.report.parent
    free_bytes = shutil.disk_usage(directory).free
    estimated_raw_budget = int(20 * 1024**3 * args.repetitions/3 * args.duration_ms/2000)
    if not args.smoke and free_bytes < estimated_raw_budget + 2 * 1024**3:
        raise RuntimeError('insufficient free space for lossless raw request evidence')
    before = source_manifest(args.shared_root, args.core_root)
    report = dict(schema_version=1, complete=False, acceptance=False,
        repetitions=args.repetitions, clock='python.monotonic_ns',
        request_clock='go.monotonic_since_process_start_ns',
        boundary_method='python-command-to-measured-line', host=platform.platform(),
        inputs=[dict(path=p, sha256=h) for p,h in before.items()], runs=[],
        budgets=dict(initial_capacity=32, max_connections=64, workers=2,
            duration_ms=args.duration_ms, warmup_ms=args.warmup_ms, think_us=1000,
            request_timeout_ms=5000, blocking_us=2000, max_error_fraction=.1,
            sample_interval_ms=50), limitations=['closed-loop coordinated omission',
            'same-host generator may limit offered load', 'TCP and HTTP1 only; no TLS measurements',
            'collection does not establish performance parity or zero regression'])
    report['disk_budget'] = dict(free_bytes_before=free_bytes,
        estimated_raw_bytes=estimated_raw_budget)
    try:
        report['compiler'] = dict(path=str(args.odin.resolve()),sha256=sha(args.odin))
        report['environment'] = dict(architecture=platform.machine(),logical_cpus=os.cpu_count(),
            monotonic_clock=vars(time.get_clock_info('monotonic')))
        report['repositories'] = {}
        for module in ('async','http','ascii'):
            selected = args.shared_root/module
            report['repositories'][module] = dict(
                revision=subprocess.check_output(['git','-C',selected,'rev-parse','HEAD'],text=True).strip(),
                branch=subprocess.check_output(['git','-C',selected,'branch','--show-current'],text=True).strip(),
                status=subprocess.check_output(['git','-C',selected,'status','--short'],text=True))
        for tool, command in [('odin',[args.odin,'version']),('go',[args.go,'version']),
                             ('cargo',[args.cargo,'--version']),('rustc',[args.rustc,'--version'])]:
            report.setdefault('tool_versions',{})[tool] = subprocess.check_output(list(map(str,command)),text=True).strip()
        report['tool_binaries'] = {}
        for name, selected in [('go',args.go),('cargo',args.cargo)]:
            path = Path(shutil.which(str(selected)) or selected).resolve()
            report['tool_binaries'][name] = dict(path=str(path),sha256=sha(path))
        sysroot = Path(subprocess.check_output([args.rustc,'--print','sysroot'],text=True).strip())
        rust_verbose = subprocess.check_output([args.rustc,'-vV'],text=True)
        args.rust_host = next(line.split(': ',1)[1] for line in rust_verbose.splitlines() if line.startswith('host: '))
        report['tool_versions']['rustc_verbose'] = rust_verbose
        rustc = sysroot/'bin/rustc'
        report['tool_binaries']['rustc'] = dict(path=str(rustc),sha256=sha(rustc))
        selected_cargo = report['tool_binaries']['cargo']
        actual_cargo = sysroot/'bin/cargo'
        if Path(selected_cargo['path']).name == 'rustup':
            actual_version = subprocess.check_output([actual_cargo,'--version'],text=True).strip()
            assert actual_version == report['tool_versions']['cargo'], 'Cargo launcher/toolchain mismatch'
            report['tool_binaries']['cargo'] = dict(path=str(actual_cargo),sha256=sha(actual_cargo),
                selected_launcher=selected_cargo)
        clang = Path(subprocess.check_output(['xcrun','--find','clang'],text=True).strip())
        report['cgo_compiler'] = dict(path=str(clang),sha256=sha(clang),
            version=subprocess.check_output(['/usr/bin/clang','--version'],text=True).strip())
        report['build_environment'] = dict(cgo_enabled_host=1,cgo_enabled_generator=0,
            CC='/usr/bin/clang',GOTOOLCHAIN='local',GOPROXY='off',cargo_offline=True,
            GOFLAGS='',RUSTFLAGS='',CARGO_ENCODED_RUSTFLAGS='',RUSTC=str(args.rustc),
            odin_optimization='speed',rust_profile='release')
        metadata = json.loads(subprocess.check_output([args.cargo,'metadata','--offline','--locked',
            '--filter-platform',args.rust_host,'--format-version','1',
            '--manifest-path',Path(__file__).resolve().parent/'tokio_server/Cargo.toml'],text=True))
        dependencies = []
        for package in metadata['packages']:
            if package['source']:
                directory_source = Path(package['manifest_path']).parent
                for path in sorted(directory_source.rglob('*')):
                    if path.is_file() and path.suffix in {'.rs','.toml','.json'}:
                        dependencies.append(dict(path=str(path),sha256=sha(path)))
        report['dependency_inputs'] = dependencies
        binaries = build(args, directory)
        report['binaries'] = {k:dict(path=str(p),sha256=sha(p)) for k,p in binaries.items()}
        configurations = list(itertools.product(('tcp','http1'), (1024,65536), ('cheap','mixed')))
        if args.smoke and not args.smoke_all:
            configurations = configurations[:1]
        for repetition in range(args.repetitions):
            for index,(protocol,payload,workload) in enumerate(configurations):
                order = ['odin','go','tokio']
                shift = (index+repetition)%3
                order = order[shift:]+order[:shift]
                for runtime in order:
                    run_host(args,binaries,directory,runtime,protocol,payload,workload,repetition,report)
        after = source_manifest(args.shared_root,args.core_root)
        if before != after:
            raise RuntimeError('source inventory changed during collection')
        report['inputs_unchanged'] = True
        report['complete'] = not args.smoke
        save(args.report, report)
        if not args.smoke:
            from validate import inspect_report
            summary = inspect_report(args.report)
            summary_path = directory/'summary.json'
            save(summary_path, summary)
            report['summary'] = dict(path=str(summary_path),sha256=sha(summary_path))
            report['acceptance'] = True
    except Exception as error:
        report['error'] = str(error)
        raise
    finally:
        save(args.report, report)
    print(json.dumps(dict(report=str(args.report), acceptance=report['acceptance'])))


if __name__ == '__main__':
    main()
