"""Independent schema/oracle mutations; no server or load jobs are launched."""
import copy
import hashlib
import itertools
import json
import tempfile
import unittest
from pathlib import Path

import sampler
import validate


class ValidatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='load107-validator-')
        cls.root = Path(cls.temp.name)
        source = cls.root / 'source.txt'
        source.write_text('fixed source witness\n')
        requests = []
        for i in range(10):
            requests.append(dict(id=i, connection=0, sequence=i, route='cheap', scheduled_ns=i*100,
                start_ns=i*100+1, end_ns=i*100+11, bytes_expected=1024,
                bytes_received=1024, error='', payload_ok=True))
        for payload, workload in itertools.product((1024, 65536), ('cheap', 'mixed')):
            rows = copy.deepcopy(requests)
            for row in rows:
                row['bytes_expected'] = row['bytes_received'] = payload
            if workload == 'mixed':
                rows[0]['route'] = 'block'
            cls.write_rows(f'{payload}-{workload}.jsonl', rows)
        samples = []
        for i in range(371):
            for role, pid in (('host', 11), ('generator', 12)):
                samples.append(dict(schema_version=1, role=role, pid=pid,
                    process_start_abstime=123, sample_ns=i*50_000_000,
                    user_cpu_ticks=i*100,system_cpu_ticks=i*20,timebase_numer=1,timebase_denom=1,
                    user_cpu_ns=i*100, system_cpu_ns=i*20, rss_bytes=4096,
                    physical_footprint_bytes=8192, os_threads=3))
        # Start must be positive; phase start/end remain covered.
        samples = [r for r in samples if r['sample_ns'] > 0]
        cls.write_rows('samples.jsonl', samples)
        cls.report = dict(schema_version=1, complete=True, repetitions=3,
            clock='python.monotonic_ns', request_clock='go.monotonic_since_process_start_ns',
            boundary_method='python-command-to-measured-line', inputs=[dict(path='source.txt',
                sha256=hashlib.sha256(source.read_bytes()).hexdigest())], runs=[],
            inputs_unchanged=True, budgets=dict(initial_capacity=32,max_connections=64,workers=2,
                think_us=1000,request_timeout_ms=5000,blocking_us=2000,sample_interval_ms=50,
                duration_ms=2000,warmup_ms=250,max_error_fraction=.1))
        witness = dict(path='source.txt',sha256=hashlib.sha256(source.read_bytes()).hexdigest())
        cls.report['compiler'] = witness
        cls.report['binaries'] = {name:dict(witness) for name in ('odin','go','tokio','generator')}
        cls.report['tool_binaries'] = {name:dict(witness) for name in ('go','cargo','rustc')}
        cls.report['dependency_inputs'] = [dict(witness)]
        for n, (runtime, protocol, payload, workload, repetition) in enumerate(itertools.product(
                ('odin', 'go', 'tokio'), ('tcp', 'http1'), (1024, 65536), ('cheap', 'mixed'), range(3))):
            cells = []
            for j, (phase, connections) in enumerate(validate.PHASES.items()):
                state = dict(runtime=runtime, active_connections=connections, workers_configured=2,
                    allocator_live_bytes=100, allocator_peak_live_bytes=200,
                    allocator_backend_retained_bytes=None, allocator_metric_scope='tracked runtime grants',
                    metrics_not_applicable={'allocator_backend_retained_bytes': 'backend opaque'})
                for field in validate.OPAQUE:
                    state[field] = 0 if runtime == 'odin' else None
                    if runtime != 'odin':
                        state['metrics_not_applicable'][field] = 'runtime opaque'
                if runtime == 'odin':
                    state.update(io_reserved=connections+1, io_capacity=33 if j < 2 else 65,
                                 task_capacity=36 if j < 2 else 68, registered_tasks=connections+1)
                cells.append(dict(phase=phase, connections=connections, start_ns=j*3_000_000_000+100_000_000,
                    end_ns=j*3_000_000_000+2_400_000_000, measurement_elapsed_ns=2_000_000_000,
                    measurement_start_ack_ns=j*3_000_000_000+200_000_000,
                    measurement_start_ack=dict(phase=phase,measurement_start_ns=0,requested_duration_ns=2_000_000_000),
                    generator_summary=dict(measurement_start_ns=0,measurement_end_ns=2_000_000_000,
                                           elapsed_ns=2_000_000_000,requests=10,error_count=0),
                    requests_path=f'{payload}-{workload}.jsonl',
                    requests_sha256=hashlib.sha256((cls.root/f'{payload}-{workload}.jsonl').read_bytes()).hexdigest(),
                    state_before=copy.deepcopy(state),
                    state_after=copy.deepcopy(state)))
            growth = dict(applicable=runtime == 'odin', error='', command_start_ns=6_600_000_000,
                command_end_ns=6_700_000_000, reason='runtime opaque', before={'tasks':36,'io':33},
                after={'tasks':68,'io':65}, metrics=dict(changed=True, reactor_wait_ns=1,
                    scheduler_wait_ns=1, both_locked_ns=10, allocation_ns=2, copy_commit_ns=3,
                    free_ns=2, total_ns=12, copied_ready_bytes=8, copied_io_bytes=64,
                    copied_free_index_bytes=8, initialized_io_slots=32, initialized_free_indices=32))
            cls.report['runs'].append(dict(id=str(n), runtime=runtime, protocol=protocol, payload=payload,
                workload=workload, repetition=repetition, host_pid=11, generator_pid=12,
                samples_path='samples.jsonl', growth=growth, cells=cells,
                ready=dict(runtime=runtime,protocol=protocol,payload=payload,workers=2,
                           initial_capacity=32,max_connections=64),
                stopped=dict(runtime=runtime, active_connections=0, clean_shutdown=True)))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    @classmethod
    def write_rows(cls, name, rows):
        (cls.root/name).write_text(''.join(json.dumps(r)+'\n' for r in rows))
        return name

    def inspect(self, report):
        path = self.root/'report.json'
        path.write_text(json.dumps(report))
        return validate.inspect_report(path)

    def mutated(self):
        return copy.deepcopy(self.report)

    def test_full_matrix_and_variance(self):
        result = self.inspect(self.report)
        self.assertEqual((result['runs'], result['cells']), (72, 432))
        self.assertFalse(result['parity_claim'])
        self.assertIn('host.cpu_one_core_percent', result['variance'][0]['metrics'])
        self.assertEqual(result['measurements'][0]['throughput'], 5)
        self.assertEqual(len(result['growths']),72)
        self.assertEqual(len(result['low_load_after_growth']),72)
        self.assertEqual(result['low_load_after_growth'][0]['throughput_ratio'],1)
        self.assertIn('state_after.allocator_live_bytes', result['variance'][0]['metrics'])

    def test_nearest_rank_and_between_run_variance(self):
        values = list(range(1, 101))
        self.assertEqual([validate.percentile(values, p) for p in (.5,.95,.99)], [50,95,99])
        self.assertGreater(validate.distribution([1,1,100])['cv'], 1)

    def test_missing_repetition_and_smoke_rejected(self):
        for mutate in (lambda r:r.update(complete=False), lambda r:r.update(repetitions=2),
                       lambda r:r['runs'].pop()):
            report = self.mutated(); mutate(report)
            with self.assertRaises(ValueError): self.inspect(report)

    def test_input_hash_change_rejected(self):
        report = self.mutated(); report['inputs'][0]['sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'input changed'): self.inspect(report)

    def test_tools_and_registry_hash_changes_rejected(self):
        for field in ('tool_binaries','dependency_inputs'):
            report=self.mutated()
            item=report[field]['cargo'] if field == 'tool_binaries' else report[field][0]
            item['sha256']='0'*64
            with self.assertRaisesRegex(ValueError,'changed'): self.inspect(report)

    def test_ack_window_and_denominator_controls(self):
        mutations = (
            lambda c:c['measurement_start_ack'].update(phase='other'),
            lambda c:c.update(measurement_start_ack_ns=0),
            lambda c:c['measurement_start_ack'].update(measurement_start_ns=1),
            lambda c:c['generator_summary'].update(measurement_start_ns=100),
            lambda c:c['generator_summary'].update(measurement_end_ns=999),
            lambda c:c['generator_summary'].update(elapsed_ns=1),
            lambda c:c['generator_summary'].update(requests=9),
            lambda c:c['generator_summary'].update(error_count=1),
            lambda c:c['generator_summary'].update(aborted=True))
        for mutate in mutations:
            report=self.mutated(); mutate(report['runs'][0]['cells'][0])
            with self.assertRaises(ValueError): self.inspect(report)
        report=self.mutated()
        report['runs'][0]['cells'][2]['measurement_start_ack_ns']=6_650_000_000
        with self.assertRaisesRegex(ValueError,'preceded'): self.inspect(report)

    def test_out_of_window_raw_rows_rejected_with_fresh_hash(self):
        report=self.mutated()
        rows=validate.read_jsonl(self.root/'1024-cheap.jsonl')
        rows[0].update(end_ns=2_000_000_001)
        name=self.write_rows('out-of-window.jsonl',rows)
        cell=report['runs'][0]['cells'][0]
        cell.update(requests_path=name,requests_sha256=hashlib.sha256((self.root/name).read_bytes()).hexdigest())
        with self.assertRaisesRegex(ValueError,'outside Go'): self.inspect(report)

    def test_duplicate_ids_missing_errors_and_corruption(self):
        original = [dict(id=i, connection=0, sequence=i, route='cheap', scheduled_ns=1,
            start_ns=2, end_ns=3, bytes_expected=1024, bytes_received=1024,
            error='', payload_ok=True) for i in range(2)]
        for field, value in (('id',0), ('sequence',0), ('payload_ok',False), ('bytes_received',1), ('end_ns',0)):
            rows=copy.deepcopy(original); rows[1][field]=value
            with self.assertRaises(ValueError): validate.request_summary(rows,1024,'cheap',100)
        rows=copy.deepcopy(original); rows[1].pop('error')
        with self.assertRaises(KeyError): validate.request_summary(rows,1024,'cheap',100)
        rows=copy.deepcopy(original); rows[1].update(error='timeout',payload_ok=False,bytes_received=0)
        result=validate.request_summary(rows,1024,'cheap',100)
        self.assertEqual(result['error_rate'],.5)
        self.assertEqual(result['requests'],2)

    def test_growth_and_drain_controls(self):
        for mutate in (lambda r:r['growth']['after'].update(io=33),
                       lambda r:r['growth'].update(command_start_ns=1),
                       lambda r:r['growth']['metrics'].update(copied_io_bytes=0),
                       lambda r:r['cells'][-1]['state_after'].update(io_capacity=33),
                       lambda r:r['cells'][0]['state_after'].update(active_connections=0)):
            report=self.mutated(); mutate(report['runs'][0])
            with self.assertRaises(ValueError): self.inspect(report)

    def test_sampler_pid_counter_coverage_controls(self):
        rows = [dict(schema_version=1,role='host',pid=11,process_start_abstime=5,
            user_cpu_ticks=i,system_cpu_ticks=i,timebase_numer=1,timebase_denom=1,
            sample_ns=t,user_cpu_ns=i,system_cpu_ns=i,rss_bytes=4096,
            physical_footprint_bytes=4096,os_threads=2) for i,t in enumerate((1,50_000_001,100_000_001))]
        for field,value in (('pid',12),('process_start_abstime',6),('user_cpu_ns',-1),
                            ('timebase_numer',125),('sample_ns',900_000_000)):
            broken=copy.deepcopy(rows); broken[-1][field]=value
            with self.assertRaises(ValueError): validate.sample_summary(broken,'host',11,2,99_000_000)
        with self.assertRaises(ValueError): validate.sample_summary(rows,'host',11,0,200_000_000)

    def test_opaque_metrics_cannot_be_fabricated_zero(self):
        report=self.mutated(); state=report['runs'][24]['cells'][0]['state_before']
        state['io_capacity']=0
        with self.assertRaisesRegex(ValueError,'opaque'): self.inspect(report)

    def test_go_exact_peak_unavailable_is_honest(self):
        state=copy.deepcopy(self.report['runs'][24]['cells'][0]['state_before'])
        state['allocator_peak_live_bytes']=None
        state['metrics_not_applicable']['allocator_peak_live_bytes']='MemStats has no exact peak'
        validate.validate_state(state,'go',1)
        state['metrics_not_applicable'].pop('allocator_peak_live_bytes')
        with self.assertRaisesRegex(ValueError,'high-water'): validate.validate_state(state,'go',1)

    def test_libproc_abi_sizes_and_sampler_failure(self):
        import ctypes
        self.assertEqual(ctypes.sizeof(sampler._Rusage),96)
        self.assertEqual(ctypes.sizeof(sampler._TaskInfo),96)
        class Reader:
            def read(self,pid):
                return dict(process_start_abstime=pid,user_cpu_ns=1,system_cpu_ns=1,
                            user_cpu_ticks=1,system_cpu_ticks=1,timebase_numer=1,timebase_denom=1,
                            rss_bytes=4096,physical_footprint_bytes=4096,os_threads=1)
        path=self.root/'mock-samples.jsonl'
        s=sampler.ProcessSampler({'host':11,'generator':12},path,reader=Reader()).start()
        s.stop()
        self.assertEqual(len(validate.read_jsonl(path)),4)
        with self.assertRaises(FileExistsError):
            sampler.ProcessSampler({'host':11,'generator':12},path,reader=Reader()).start()


if __name__ == '__main__':
    unittest.main()
