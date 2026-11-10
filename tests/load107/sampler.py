"""Independent Darwin process samples; cumulative CPU times and sizes are bytes/ns.

ABI source: macOS SDK sys/proc_info.h, sys/resource.h and libproc.h.
The sampler never infers allocator ownership from RSS. Sampled maxima are not
kernel high-water marks. Stop sampling before terminating either owned process.
"""
import ctypes
import json
import platform
import threading
import time
from pathlib import Path


class _Rusage(ctypes.Structure):
    _fields_ = [('uuid', ctypes.c_uint8 * 16)] + [
        (name, ctypes.c_uint64) for name in (
            'user', 'system', 'idle_wakeups', 'interrupt_wakeups', 'pageins',
            'wired', 'resident', 'footprint', 'start', 'exit')]


class _TaskInfo(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in (
        'virtual', 'resident', 'total_user', 'total_system',
        'threads_user', 'threads_system')] + [
        (name, ctypes.c_int32) for name in (
            'policy', 'faults', 'pageins', 'cow_faults', 'messages_sent',
            'messages_received', 'syscalls_mach', 'syscalls_unix', 'csw',
            'threadnum', 'numrunning', 'priority')]


class _Timebase(ctypes.Structure):
    _fields_ = [('numer', ctypes.c_uint32), ('denom', ctypes.c_uint32)]


class DarwinReader:
    def __init__(self):
        if platform.system() != 'Darwin':
            raise RuntimeError('Darwin libproc sampler requires macOS')
        self.lib = ctypes.CDLL('/usr/lib/libproc.dylib', use_errno=True)
        self.lib.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
        self.lib.proc_pid_rusage.restype = ctypes.c_int
        self.lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                                        ctypes.c_void_p, ctypes.c_int]
        self.lib.proc_pidinfo.restype = ctypes.c_int
        system = ctypes.CDLL('/usr/lib/libSystem.B.dylib')
        system.mach_timebase_info.argtypes = [ctypes.POINTER(_Timebase)]
        system.mach_timebase_info.restype = ctypes.c_int
        self.timebase = _Timebase()
        if system.mach_timebase_info(ctypes.byref(self.timebase)) != 0 or not self.timebase.denom:
            raise RuntimeError('mach_timebase_info failed')

    def read(self, pid):
        usage, task = _Rusage(), _TaskInfo()
        if self.lib.proc_pid_rusage(pid, 0, ctypes.byref(usage)) != 0:
            raise OSError(ctypes.get_errno(), f'proc_pid_rusage({pid})')
        size = ctypes.sizeof(task)
        if self.lib.proc_pidinfo(pid, 4, 0, ctypes.byref(task), size) != size:
            raise OSError(ctypes.get_errno(), f'proc_pidinfo({pid}) short/failed read')
        numer, denom = self.timebase.numer, self.timebase.denom
        return dict(process_start_abstime=usage.start, user_cpu_ticks=usage.user,
                    system_cpu_ticks=usage.system, timebase_numer=numer, timebase_denom=denom,
                    user_cpu_ns=usage.user*numer//denom,
                    system_cpu_ns=usage.system*numer//denom, rss_bytes=usage.resident,
                    physical_footprint_bytes=usage.footprint, os_threads=task.threadnum)


class ProcessSampler:
    def __init__(self, processes, output_path, interval_s=.05, reader=None):
        if not .02 <= interval_s <= .05:
            raise ValueError('sampling interval must be 20–50 ms')
        if set(processes) != {'host', 'generator'} or any(p <= 0 for p in processes.values()):
            raise ValueError('two positive owned host/generator PIDs required')
        self.processes = dict(processes)
        self.path = Path(output_path)
        self.interval = interval_s
        self.reader = reader or DarwinReader()
        self._stop = threading.Event()
        self._thread = None
        self._error = None
        self._identity = {}

    def _sample(self, output):
        for role, pid in self.processes.items():
            before = time.monotonic_ns()
            values = self.reader.read(pid)
            after = time.monotonic_ns()
            identity = values['process_start_abstime']
            if identity <= 0 or self._identity.setdefault(role, identity) != identity:
                raise RuntimeError(f'{role} process identity changed')
            output.write(json.dumps(dict(schema_version=1, role=role, pid=pid,
                sample_ns=after, read_started_ns=before, **values)) + '\n')
        output.flush()

    def start(self):
        if self._thread is not None:
            raise RuntimeError('sampler already started')
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._output = self.path.open('x')
        try:
            self._sample(self._output)
        except BaseException:
            self._output.close()
            raise
        def run():
            try:
                while not self._stop.wait(self.interval):
                    self._sample(self._output)
            except BaseException as error:
                self._error = error
        self._thread = threading.Thread(target=run, name='load107-process-sampler', daemon=True)
        self._thread.start()
        return self

    def stop(self):
        if self._thread is None:
            raise RuntimeError('sampler not started')
        self._stop.set()
        self._thread.join(timeout=2)
        if self._thread.is_alive():
            raise RuntimeError('sampler did not stop')
        try:
            if self._error:
                raise self._error
            self._sample(self._output)
        finally:
            self._output.close()

