#!/usr/bin/env python3
"""Owned DNS -> numeric TCP -> authenticated TLS budget acceptance gate."""
import argparse
import contextlib
import errno
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
p = argparse.ArgumentParser()
p.add_argument('--odin', required=True)
p.add_argument('--go', required=True)
p.add_argument('--go-root', required=True)
p.add_argument('--clang-dir')
p.add_argument('--sanitize', choices=['address', 'thread'])
p.add_argument('--report', required=True)
a = p.parse_args()
env = dict(os.environ, GOROOT=a.go_root, GOTOOLCHAIN='local', GOPROXY='off',
           GOSUMDB='off', CGO_ENABLED='0', GOCACHE='/tmp/webtools-task-tls-go-cache')
if a.clang_dir:
    env['PATH'] = a.clang_dir + os.pathsep + env['PATH']
report = {'passed': False, 'commands': [], 'cells': [], 'source_hashes': {},
          'scope': 'owned loopback DNS/TCP/Go TLS; one original monotonic budget, one runtime worker'}
runtime = HERE.parent.parent
adapter = HERE.parent
if not (runtime / 'runtime.odin').exists():
    runtime = HERE.parents[1] / 'src/async'
    adapter = HERE.parents[1] / 'src/async_connection'
for label, directory in [('runtime', runtime), ('adapter', adapter), ('fixture', HERE/'testdata/outbound')]:
    for source in directory.glob('*.odin'):
        report['source_hashes'][label+'/'+source.name] = hashlib.sha256(source.read_bytes()).hexdigest()
report['gate_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def run(command, timeout=20):
    command = [str(x) for x in command]
    start = time.monotonic()
    child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, env=env, start_new_session=True)
    try:
        out, err = child.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(child.pid, signal.SIGKILL)
        out, err = child.communicate()
        report['commands'].append(dict(command=command, returncode=child.returncode,
                                       stdout=out, stderr=err, timeout=True))
        raise
    report['commands'].append(dict(command=command, returncode=child.returncode,
                                   stdout=out, stderr=err, seconds=time.monotonic()-start))
    assert child.returncode == 0, (command, out, err)
    return out


@contextlib.contextmanager
def tls_peer(binary, delay_ms):
    command = [str(binary), '-dir', str(HERE/'testdata/peer/credentials'),
               '-delay-ms', str(delay_ms)]
    child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, env=env, start_new_session=True)
    try:
        assert select.select([child.stdout], [], [], 10)[0], 'TLS readiness timeout'
        endpoint = child.stdout.readline().strip()
        host, port = endpoint.split(':')
        assert host == '127.0.0.1'
        yield host, int(port)
    finally:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGTERM)
        try:
            child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            child.communicate(timeout=5)


class DNSPeer:
    def __init__(self, delay_ms=0, failure=False, drop=False, multiple=False):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(('127.0.0.1', 0))
        self.socket.settimeout(.05)
        self.endpoint = '%s:%d' % self.socket.getsockname()
        self.delay_ms, self.failure, self.drop = delay_ms, failure, drop
        self.multiple = multiple
        self.messages, self.errors = [], []
        self.message_event = threading.Event()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)

    def serve(self):
        try:
            for _ in range(8):
                if self.stop.is_set():
                    return
                try:
                    query, client = self.socket.recvfrom(4096)
                except socket.timeout:
                    continue
                assert len(query) >= 17 and query[2:12] == b'\x01\x00\x00\x01'+b'\0'*6
                at, labels = 12, []
                while query[at]:
                    size = query[at]
                    assert 0 < size <= 63 and at+size+1 < len(query)
                    labels.append(query[at+1:at+1+size].decode('ascii'))
                    at += size+1
                at += 1
                assert '.'.join(labels) == 'localhost'
                qtype, qclass = struct.unpack('!HH', query[at:at+4])
                assert qclass == 1 and qtype in ([1, 28] if self.multiple else [1])
                address = '::1' if qtype == 28 else '127.0.0.1'
                assert len(query) == at+4
                self.messages.append(dict(question='localhost', id=query[:2].hex(),
                                          addresses=[] if self.failure else [address]))
                self.message_event.set()
                if self.drop:
                    continue
                if self.stop.wait(self.delay_ms/1000):
                    return
                wire = socket.inet_pton(socket.AF_INET6 if qtype == 28 else socket.AF_INET, address)
                answers = b'\xc0\x0c'+struct.pack('!HHIH', qtype, 1, 0, len(wire))+wire
                count = 0 if self.failure else 1
                response = query[:2]+struct.pack('!HHHHH', 0x8183 if self.failure else 0x8180,
                                               1, count, 0, 0)+query[12:]
                self.socket.sendto(response+(b'' if self.failure else answers), client)
        except Exception as error:
            self.errors.append(repr(error))

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(timeout=2)
        self.socket.close()
        assert not self.thread.is_alive() and not self.errors, self.errors


# This owned TCP proxy observes whether a phase starts native TCP/TLS traffic.
class TCPProxy:
    def __init__(self, target):
        self.target = target
        self.socket = socket.socket()
        self.socket.bind(('127.0.0.1', 0))
        self.socket.listen(4)
        self.socket.settimeout(.05)
        self.port = self.socket.getsockname()[1]
        self.refused6 = socket.socket(socket.AF_INET6)
        self.refused6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self.refused6.bind(('::1', self.port))
        self.refused6.close()
        with socket.socket(socket.AF_INET6) as probe:
            probe.settimeout(.5)
            assert probe.connect_ex(('::1', self.port)) == errno.ECONNREFUSED
        self.accepted = self.client_bytes = 0
        self.accepted_event, self.data_event = threading.Event(), threading.Event()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.errors = []

    def serve(self):
        try:
            while not self.stop.is_set():
                try:
                    client, _ = self.socket.accept()
                except socket.timeout:
                    continue
                self.accepted += 1
                self.accepted_event.set()
                with client, socket.create_connection(self.target, timeout=2) as upstream:
                    for connection in [client, upstream]:
                        connection.setblocking(False)
                    while not self.stop.is_set():
                        ready, _, _ = select.select([client, upstream], [], [], .05)
                        for source in ready:
                            try:
                                data = source.recv(65536)
                            except (ConnectionResetError, BrokenPipeError):
                                return
                            if not data:
                                return
                            if source is client:
                                self.client_bytes += len(data)
                                self.data_event.set()
                            dest = upstream if source is client else client
                            # These finite local fixture flights fit the proxy's socket buffer.
                            dest.setblocking(True)
                            dest.settimeout(2)
                            try:
                                dest.sendall(data)
                            except (ConnectionResetError, BrokenPipeError):
                                return
                            dest.setblocking(False)
        except Exception as error:
            self.errors.append(repr(error))

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(timeout=3)
        self.socket.close()
        self.refused6.close()
        assert not self.thread.is_alive() and not self.errors, self.errors


def check(result, expectation, proxy, dns):
    assert result['memory_final'] == 0 and result['fds_before'] == result['fds_after']
    assert result['fds_runtime_before'] == result['fds_runtime_after']
    assert result['heartbeats'] >= 1
    if result['mode'] == 'multiple':
        assert result['connect_yields'] == 1
        assert [m['addresses'] for m in dns.messages] == [['::1'], ['127.0.0.1']]
    assert dns.message_event.wait(.5) and 1 <= len(dns.messages) <= 4
    if expectation == 'success':
        assert result['authenticated'] and result['writes'] == result['closes'] == result['hs_calls'] == 1
        assert result['auth_at'] <= result['budget_at']
        assert 0 < result['dns_heartbeat_at'] <= result['dns_at']
        assert 0 < result['tls_heartbeat_at'] <= result['auth_at']
    else:
        assert not result['authenticated'] and result['writes'] == 0
        if expectation == 'dns-timeout': assert result['dns'] == 'Timeout'
        if expectation == 'dns-failure': assert result['dns'] == 'Name_Error'
        if expectation == 'refused': assert result['connect'] == 'Network_Error'
        if expectation == 'gap':
            key = 'connect' if result['mode'] == 'dns-gap' else 'handoff'
            assert result[key] == 'Timeout' and result['hs_calls'] == 0
        if expectation == 'tls-timeout':
            assert result['handshake'] == result['request'] == 'Timeout'
            assert result['closes'] == result['hs_calls'] == 1
            assert result['end_at'] >= result['budget_at']
            start = result['budget_at'] - result['duration_ns']
            assert result['dns_at'] - start >= 120_000_000
            assert 0 < result['budget_at'] - result['tls_at'] < 300_000_000
        if expectation == 'cancel': assert result['request'] == 'Cancelled'
        if expectation == 'auth':
            assert result['hs_calls'] == result['closes'] == 1
            assert result['x509'] == 'Hostname_Mismatch'
    if proxy is not None:
        before_connect = expectation in ['dns-timeout', 'dns-failure'] or result['mode'] in ['dns-gap', 'cancel-dns']
        if before_connect:
            assert not proxy.accepted_event.wait(.05) and proxy.accepted == proxy.client_bytes == 0
        elif result['mode'] == 'tls-gap':
            assert proxy.accepted_event.wait(.5) and proxy.accepted == 1 and proxy.client_bytes == 0
        else:
            assert proxy.data_event.wait(.5) and proxy.accepted == 1 and proxy.client_bytes > 0


try:
    report['odin_version'] = run([a.odin, 'version']).strip()
    report['odin_sha256'] = hashlib.sha256(Path(a.odin).read_bytes()).hexdigest()
    report['go_version'] = run([a.go, 'version']).strip()
    core = Path(run([a.odin, 'root']).strip())/'core'
    report['core_sources'] = {}
    for directory in [core/'crypto/tls', core/'net']:
        for source in directory.rglob('*.odin'):
            report['core_sources'][str(source.relative_to(core))] = hashlib.sha256(source.read_bytes()).hexdigest()
    for source in (HERE/'testdata/peer').rglob('*'):
        if source.is_file():
            report['source_hashes']['peer/'+str(source.relative_to(HERE/'testdata/peer'))] = hashlib.sha256(source.read_bytes()).hexdigest()
    root_pem = HERE/'testdata/client/root.pem'
    report['source_hashes']['trusted-root'] = hashlib.sha256(root_pem.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix='webtools-outbound88-') as td:
        temp = Path(td)
        flags = ['-thread-count:1', '-vet', '-warnings-as-errors', '-vet-packages:async,connection,main']
        flags += ['-sanitize:'+a.sanitize] if a.sanitize else ['-o:speed']
        fixture, control, peer = temp/'fixture', temp/'rebased-control', temp/'peer'
        run([a.odin, 'build', HERE/'testdata/outbound', '-out:'+str(fixture), *flags], 120)
        run([a.odin, 'build', HERE/'testdata/outbound', '-out:'+str(control),
             '-define:REBASE_TLS_FOR_TEST_ONLY=true', *flags], 120)
        run([a.go, 'build', '-o', peer, HERE/'testdata/peer/server.go'], 120)
        report['binaries'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in [fixture, control, peer]}
        cases = [
            ('success', 'success', 20, 0, 1000),
            ('multiple', 'success', 20, 0, 1000),
            ('dns-timeout', 'dns-timeout', 0, 0, 80),
            ('dns-failure', 'dns-failure', 0, 0, 1000),
            ('refused', 'refused', 0, 0, 1000),
            ('dns-gap', 'gap', 0, 0, 80),
            ('tls-gap', 'gap', 0, 0, 80),
            ('tls-timeout', 'tls-timeout', 150, 300, 400),
            ('wrong-host', 'auth', 20, 0, 1000),
            ('cancel-dns', 'cancel', 0, 0, 1000),
            ('cancel-tls', 'cancel', 20, 300, 1000),
        ]
        for mode, expectation, dns_delay, tls_delay, budget_ms in cases:
            with tls_peer(peer, tls_delay) as target, TCPProxy(target) as proxy:
                # Reserve then close a local ephemeral port, and verify active refusal.
                # Darwin leaves bound non-listeners Pending rather than refusing.
                with socket.socket() as refused:
                    refused.bind(('127.0.0.1', 0))
                    port = refused.getsockname()[1] if mode == 'refused' else proxy.port
                    refused.close()
                    if mode == 'refused':
                        with socket.socket() as probe:
                            probe.settimeout(.5)
                            assert probe.connect_ex(('127.0.0.1', port)) == errno.ECONNREFUSED
                    with DNSPeer(dns_delay, failure=mode == 'dns-failure',
                                 drop=mode in ['dns-timeout', 'cancel-dns'], multiple=mode == 'multiple') as dns:
                        result = json.loads(run([fixture, dns.endpoint, port, mode, budget_ms]))
                        check(result, expectation, None if mode == 'refused' else proxy, dns)
                        report['cells'].append(dict(mode=mode, result=result, dns=dns.messages,
                                                   tcp_accepts=proxy.accepted, client_bytes=proxy.client_bytes,
                                                   dns_delay_ms=dns_delay, tls_delay_ms=tls_delay, passed=True))
                        print(mode, 'PASS', flush=True)
        # A deliberately rebased fixture must authenticate after the original cutoff.
        # This positive counterexample proves the combined-delay cell catches rebasing.
        with tls_peer(peer, 300) as target, TCPProxy(target) as proxy, DNSPeer(150) as dns:
            result = json.loads(run([control, dns.endpoint, proxy.port, 'tls-timeout', 400]))
            assert result['rebased_control'] and result['authenticated'] and result['writes'] == 1
            assert result['auth_at'] > result['budget_at'] and result['memory_final'] == 0
            assert result['fds_before'] == result['fds_after']
            try:
                check(result, 'tls-timeout', proxy, dns)
            except AssertionError:
                report['rebased_control'] = dict(result=result, caught_by_timeout_assertion=True)
            else:
                raise AssertionError('timeout assertion accepted the rebased control')
            print('rebased-control counterexample PASS', flush=True)
    report['passed'] = True
finally:
    Path(a.report).write_text(json.dumps(report, indent=2)+'\n')
