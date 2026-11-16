#!/usr/bin/env python3
"""Run public suites and private tests without exposing library internals."""
import argparse
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ('.', 'connection', 'offload', 'signal')


def stage(destination):
    """Keep relative package imports valid in the private-test copy."""
    for package in PACKAGES:
        target = destination / package
        target.mkdir(parents=True, exist_ok=True)
        for source in (ROOT / package).glob('*.odin'):
            shutil.copy2(source, target / source.name)
        for source in (ROOT / package / 'tests/internal').glob('*.odin'):
            shutil.copy2(source, target / source.name)


def run(command):
    child = subprocess.Popen(command, start_new_session=True)
    try:
        code = child.wait(timeout=300)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        os.killpg(child.pid, signal.SIGTERM)
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
        raise
    if code:
        raise subprocess.CalledProcessError(code, command)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--odin', default=os.environ.get('ODIN', 'odin'))
    parser.add_argument('--package', choices=('all', 'async', *PACKAGES[1:]), default='all')
    parser.add_argument('--internal-only', action='store_true')
    parser.add_argument('flags', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    flags = args.flags[1:] if args.flags[:1] == ['--'] else args.flags
    packages = PACKAGES if args.package == 'all' else (
        '.' if args.package == 'async' else args.package,
    )
    with tempfile.TemporaryDirectory(prefix='odin-async-tests-') as temporary:
        work = Path(temporary)
        staged = work / 'async'
        stage(staged)
        if not any(flag.startswith('-out:') for flag in flags):
            flags = ['-out:' + str(work / 'tests'), *flags]
        for package in packages:
            label = 'async' if package == '.' else package
            if (ROOT / package / 'tests/internal').is_dir():
                print(f'Testing {label} internals', flush=True)
                run([args.odin, 'test', str(staged / package), *flags])
            if not args.internal_only:
                print(f'Testing {label} public API', flush=True)
                run([args.odin, 'test', str(ROOT / package / 'tests'), *flags])


if __name__ == '__main__':
    main()
