#!/usr/bin/env python3
"""Darwin owned-loopback connect lifecycle and observed backlog outcomes."""
import argparse
import contextlib
from pathlib import Path
import socket
import subprocess
import tempfile

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--odin',required=True)
args=parser.parse_args()
root=Path(__file__).resolve().parent
with tempfile.TemporaryDirectory(prefix='async-connect-lifecycle-') as temporary:
    binary=Path(temporary)/'fixture'
    subprocess.run([args.odin,'build',str(root/'testdata/connect_lifecycle'),'-sanitize:address','-warnings-as-errors','-out:'+str(binary)],check=True)
    for mode in ('success','refusal','elapsed','cancel'):
        subprocess.run([str(binary),mode],check=True,timeout=10)
    with contextlib.ExitStack() as stack:
        listener=stack.enter_context(socket.socket());listener.bind(('127.0.0.1',0));listener.listen(1)
        full=False
        for _ in range(256):
            pending=stack.enter_context(socket.socket());pending.settimeout(.02)
            try:pending.connect(listener.getsockname())
            except (TimeoutError,ConnectionResetError,ConnectionRefusedError):full=True;break
        if full:
            subprocess.run([str(binary),'backlog',str(listener.getsockname()[1])],check=True,timeout=10)
        else:print('SKIP backlog: owned listen queue not saturated; no pending/timeout branch verdict')
print('Connect lifecycle completed: numeric owned endpoints only; backlog line reports actual observed branches')
