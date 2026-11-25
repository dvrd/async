#!/usr/bin/env python3
"""Repeatable native server gate: credentials, engine and async TCP.

The x509 tests stay with the Odin fork and the surf checks with surf.
"""
import sys; sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1])); import interop_layout
import argparse
import hashlib
import json
import os
import pathlib
import platform
import re
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--odin', required=True)
    parser.add_argument('--go', required=True)
    parser.add_argument('--go-root', required=True)
    parser.add_argument('--openssl', required=True)
    parser.add_argument('--sanitize', choices=['address', 'thread'], default='address')
    parser.add_argument('--report', required=True)
    args = parser.parse_args()
    root = pathlib.Path(__file__).resolve().parents[3]
    compiler = pathlib.Path(args.odin).resolve()
    report = {
        'scope': 'native credentials/recordless engine/async TCP correctness and ownership; no platform/throughput certification',
        'platform': platform.platform(), 'machine': platform.machine(),
        'compiler_sha256': hashlib.sha256(compiler.read_bytes()).hexdigest(),
        'sanitizer': args.sanitize, 'checks': [], 'passed': False,
    }
    destination = pathlib.Path(args.report).resolve()

    def check(name, command, timeout=600, env=None):
        started = time.monotonic()
        result = subprocess.run([str(x) for x in command], cwd=root, capture_output=True,
                                text=True, timeout=timeout, env=env)
        record = {'name': name, 'command': [str(x) for x in command],
                  'returncode': result.returncode, 'stdout': result.stdout,
                  'stderr': result.stderr, 'seconds': time.monotonic() - started}
        report['checks'].append(record)
        if result.returncode:
            raise RuntimeError(f'{name} failed: {result.stdout}\n{result.stderr}')
        print(f'{name}: pass', flush=True)
        return result.stdout.strip()

    try:
        report['compiler_version'] = check('compiler', [compiler, 'version'])
        report['openssl_version'] = check('OpenSSL', [args.openssl, 'version'])
        with tempfile.TemporaryDirectory(prefix='webtools-verify157-') as temporary:
            temp = pathlib.Path(temporary)
            flags = ['-warnings-as-errors', '-sanitize:' + args.sanitize,
                     '-define:ODIN_TEST_THREADS=1', '-define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true']
            # The package's own tests run through the harness, which stages
            # them inside the package. Its output carries the measurements
            # read below.
            harness = dict(os.environ, ODIN=str(compiler))
            for name, package in [('server', 'tls'), ('credentials', 'tls/credentials'),
                                  ('credential-store', 'tls/credentials/store')]:
                check(name, ['task', 'test:odin', '--', '--package', package, '--', *flags], env=harness)
            check('public-owner', [compiler, 'run', root/'tests/e2e/tls/server_owner',
                                   '-warnings-as-errors', '-sanitize:' + args.sanitize,
                                   interop_layout.flag(temp), '-out:' + str(temp/'owner')])
            peer_report = temp/'peers.json'
            check('independent-peers', ['python3', root/'tests/e2e/tls/server_flight.py',
                  '--odin', compiler, '--go', args.go, '--go-root', args.go_root,
                  '--openssl', args.openssl, '--sanitize', args.sanitize, '--report', peer_report])
            report['peers'] = json.loads(peer_report.read_text())
            signing_report = temp/'signing.json'
            check('concurrent-signing', ['python3', root/'tests/e2e/tls/credentials/concurrency.py',
                  '--odin', compiler, '--go', args.go, '--go-root', args.go_root,
                  '--openssl', args.openssl, '--sanitize', args.sanitize, '--report', signing_report])
            report['signing'] = json.loads(signing_report.read_text())
            tcp_report = temp/'tcp.json'
            check('async-tcp', ['python3', root/'tests/e2e/tls/server_tcp.py',
                  '--odin', compiler, '--go', args.go, '--go-root', args.go_root,
                  '--openssl', args.openssl, '--sanitize', args.sanitize, '--report', tcp_report])
            report['tcp'] = json.loads(tcp_report.read_text())
        output = next(x['stdout'] for x in report['checks'] if x['name'] == 'server')
        owner = re.search(r'retry fixed owner=(\d+) event=(\d+)', output)
        transient = re.search(r'retry max first\+second hello\+scratch=(\d+) bytes/(\d+) grants', output)
        if not owner or not transient:
            raise RuntimeError('missing server memory measurement evidence')
        report['measured_engine'] = {'owner_bytes': int(owner[1]), 'event_bytes': int(owner[2]),
                                    'retry_peak_grant_bytes': int(transient[1]),
                                    'simultaneous_grants': int(transient[2])}
        report['passed'] = True
    finally:
        destination.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'passed': True, 'report': str(destination)}, indent=2))


if __name__ == '__main__':
    main()
