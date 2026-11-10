#!/usr/bin/env python3
"""Recompute OKAMI-107 measurements from raw evidence; never certify parity."""
import argparse
import hashlib
import itertools
import json
import math
from pathlib import Path
import statistics

PHASES = {'low1': 1, 'below16': 16, 'at32': 32, 'above33': 33,
          'above64': 64, 'drained_low1': 1}
OPAQUE = ('task_capacity', 'io_capacity', 'registered_tasks', 'retiring_tasks',
          'ready_tasks', 'running_callbacks', 'io_reserved')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def integer(value, minimum=0):
    return type(value) is int and value >= minimum


def percentile(values, fraction):
    require(bool(values), 'percentile requires samples')
    return sorted(values)[math.ceil(len(values) * fraction) - 1]


def distribution(values):
    mean = statistics.mean(values)
    sd = statistics.stdev(values) if len(values) > 1 else 0
    return dict(n=len(values), median=statistics.median(values), minimum=min(values),
                maximum=max(values), mean=mean, sample_sd=sd,
                cv=sd / mean if mean else None)


def read_jsonl(path):
    with path.open() as source:
        return [json.loads(line) for line in source if line.strip()]


def resolve(root, path):
    return root / Path(path)


def validate_state(state, runtime, connections):
    require(state['runtime'] == runtime, 'state runtime mismatch')
    require(state['active_connections'] == connections, 'connection barrier mismatch')
    require(state['workers_configured'] == 2, 'worker configuration mismatch')
    na = state['metrics_not_applicable']
    for key in OPAQUE:
        value = state[key]
        if runtime == 'odin':
            require(integer(value), f'native {key} missing/invalid')
        else:
            require(value is None and bool(na.get(key)), f'opaque {key} must be explained null')
    live, peak = state['allocator_live_bytes'], state['allocator_peak_live_bytes']
    require(integer(live), 'missing/invalid meaningful allocator live ownership')
    require((integer(peak) and peak >= live) or
            (runtime == 'go' and peak is None and bool(na.get('allocator_peak_live_bytes'))),
            'missing/invalid meaningful allocator high-water ownership')
    require(bool(state['allocator_metric_scope']), 'allocator metric scope absent')
    retained = state['allocator_backend_retained_bytes']
    require(integer(retained) or (retained is None and bool(na.get('allocator_backend_retained_bytes'))),
            'backend retention must be measured or explicitly unknown')
    if runtime == 'odin':
        require(state['io_reserved'] >= connections, 'reserved IO below active connections')
        require(state['io_capacity'] >= state['io_reserved'], 'IO capacity below reservations')
        require(state['task_capacity'] >= state['registered_tasks'] + state['retiring_tasks'],
                'task capacity below live ownership')


def sample_summary(samples, role, pid, start, end):
    selected = [r for r in samples if r['role'] == role]
    require(len(selected) >= 2, f'{role} samples missing')
    identity = selected[0]['process_start_abstime']
    previous = None
    for row in selected:
        require(row['schema_version'] == 1 and row['pid'] == pid, 'sample process mismatch')
        require(integer(identity, 1) and row['process_start_abstime'] == identity, 'PID identity changed')
        numer, denom = row['timebase_numer'], row['timebase_denom']
        require(integer(numer, 1) and integer(denom, 1), 'invalid Mach timebase')
        for name in ('user', 'system'):
            ticks = row[f'{name}_cpu_ticks']
            require(integer(ticks) and row[f'{name}_cpu_ns'] == ticks*numer//denom,
                    'CPU tick-to-nanosecond conversion mismatch')
        for key in ('sample_ns', 'user_cpu_ns', 'system_cpu_ns', 'rss_bytes',
                    'physical_footprint_bytes', 'os_threads'):
            require(integer(row[key], 1 if key in ('sample_ns', 'os_threads') else 0),
                    f'invalid sample {key}')
        if previous:
            require(row['sample_ns'] > previous['sample_ns'], 'sample clock not increasing')
            require(row['sample_ns'] - previous['sample_ns'] <= 250_000_000,
                    'sampler coverage gap exceeds 250ms')
            require(row['user_cpu_ns'] >= previous['user_cpu_ns'] and
                    row['system_cpu_ns'] >= previous['system_cpu_ns'], 'CPU counters decreased')
        previous = row
    left = [r for r in selected if r['sample_ns'] <= start]
    right = [r for r in selected if r['sample_ns'] >= end]
    require(bool(left) and bool(right), f'{role} samples do not bracket phase')
    a, b = left[-1], right[0]
    require(start - a['sample_ns'] <= 250_000_000 and b['sample_ns'] - end <= 250_000_000,
            'phase CPU boundary too far from sample')
    window = [r for r in selected if a['sample_ns'] <= r['sample_ns'] <= b['sample_ns']]
    cpu = b['user_cpu_ns'] + b['system_cpu_ns'] - a['user_cpu_ns'] - a['system_cpu_ns']
    return dict(cpu_window_start_ns=a['sample_ns'], cpu_window_end_ns=b['sample_ns'],
                cpu_ns=cpu, cpu_one_core_percent=100 * cpu / (b['sample_ns'] - a['sample_ns']),
                sampled_max_rss_bytes=max(r['rss_bytes'] for r in window),
                sampled_max_physical_footprint_bytes=max(r['physical_footprint_bytes'] for r in window),
                os_threads_min=min(r['os_threads'] for r in window),
                os_threads_max=max(r['os_threads'] for r in window))


def request_summary(rows, payload, workload, elapsed):
    require(bool(rows) and integer(elapsed, 1), 'missing requests or measurement denominator')
    ids, sequences = set(), set()
    latencies, by_route, errors = [], {}, {}
    for row in rows:
        require(row['id'] not in ids, 'duplicate request ID')
        ids.add(row['id'])
        sequence = (row['connection'], row['sequence'])
        require(sequence not in sequences, 'duplicate connection sequence')
        sequences.add(sequence)
        a, b, c = row['scheduled_ns'], row['start_ns'], row['end_ns']
        require(integer(a) and integer(b) and integer(c) and a <= b <= c, 'bad request timestamps')
        require(row['bytes_expected'] == payload and integer(row['bytes_received']), 'payload size mismatch')
        require(isinstance(row['error'], str) and type(row['payload_ok']) is bool, 'error/payload outcome absent')
        route = row['route']
        require(route in ('cheap', 'block'), 'unknown route')
        require(workload == 'mixed' or route == 'cheap', 'cheap workload contains blocking route')
        if row['error']:
            errors[row['error']] = errors.get(row['error'], 0) + 1
        else:
            require(row['payload_ok'] and row['bytes_received'] == payload, 'unreported payload corruption')
        # Every completed outcome contributes latency, including failed requests.
        latencies.append(c - b)
        by_route.setdefault(route, []).append(c - b)
    if workload == 'mixed':
        require(set(by_route) == {'cheap', 'block'}, 'mixed workload missing route class')
    def tails(values):
        return {f'p{p}_ns': percentile(values, p / 100) for p in (50, 95, 99)}
    failed = sum(errors.values())
    return dict(requests=len(rows), successful=len(rows)-failed, errors=errors,
                error_rate=failed / len(rows), elapsed_ns=elapsed,
                throughput=(len(rows)-failed) * 1e9 / elapsed,
                attempted_throughput=len(rows) * 1e9 / elapsed,
                **tails(latencies), routes={k: dict(n=len(v), **tails(v)) for k, v in by_route.items()})


def validate_growth(run):
    growth = run['growth']
    cell = next(c for c in run['cells'] if c['phase'] == 'at32')
    require(cell['start_ns'] < growth['command_start_ns'] <= growth['command_end_ns'] < cell['end_ns'],
            'growth not measured during active at32 phase')
    require(cell['measurement_start_ack_ns'] < growth['command_start_ns'],
            'growth preceded measurement-start acknowledgement')
    if run['runtime'] != 'odin':
        require(growth['applicable'] is False and bool(growth.get('reason')),
                'baseline growth must be explicitly not applicable')
        return
    require(growth['applicable'] is True and growth['error'] in ('', 'None', None), 'native growth failed')
    before, after, metrics = growth['before'], growth['after'], growth['metrics']
    require(after['tasks'] > before['tasks'] and after['io'] > before['io'], 'native storage did not grow')
    require(metrics['changed'] is True, 'native growth change missing')
    times = ('reactor_wait_ns', 'scheduler_wait_ns', 'both_locked_ns', 'allocation_ns',
             'copy_commit_ns', 'free_ns', 'total_ns')
    for key in times:
        require(integer(metrics[key]), f'invalid growth time {key}')
    require(metrics['total_ns'] >= metrics['both_locked_ns'] > 0, 'invalid lock hold timing')
    require(all(metrics['total_ns'] >= metrics[k] for k in times), 'growth component exceeds total')
    copied = ('copied_ready_bytes', 'copied_io_bytes', 'copied_free_index_bytes')
    require(all(integer(metrics[k]) for k in copied) and metrics['copied_io_bytes'] > 0,
            'growth copy measurement absent')
    require(metrics['initialized_io_slots'] == after['io'] - before['io'] and
            metrics['initialized_free_indices'] == after['io'] - before['io'],
            'growth initialization count mismatch')
    drained = next(c for c in run['cells'] if c['phase'] == 'drained_low1')
    require(drained['state_after']['io_capacity'] == after['io'], 'drain lost high-water capacity')


def inspect_report(path):
    path = Path(path)
    report = json.loads(path.read_text())
    require(report['schema_version'] == 1 and report['complete'] is True, 'incomplete/non-v1 report')
    repetitions = report['repetitions']
    require(integer(repetitions, 3), 'at least three repetitions required')
    require(report['clock'] == 'python.monotonic_ns', 'unknown sampler clock')
    require(report['request_clock'] == 'go.monotonic_since_process_start_ns', 'unknown request clock')
    require(report['boundary_method'] == 'python-command-to-measured-line', 'unknown phase boundary method')
    budgets = report['budgets']
    for name, value in dict(initial_capacity=32, max_connections=64, workers=2,
                            think_us=1000, request_timeout_ms=5000, blocking_us=2000,
                            sample_interval_ms=50).items():
        require(budgets[name] == value, f'workload budget mismatch: {name}')
    require(integer(budgets['duration_ms'], 2000) and integer(budgets['warmup_ms'], 250),
            'measurement/warmup shorter than declared contract')
    require(budgets['max_error_fraction'] == .1, 'error stop budget mismatch')
    require(report['inputs_unchanged'] is True, 'source inventory guard missing')
    require(bool(report['inputs']), 'input provenance missing')
    seen_paths = set()
    for item in report['inputs']:
        source = resolve(path.parent, item['path'])
        require(str(source) not in seen_paths, 'duplicate input provenance')
        seen_paths.add(str(source))
        require(hashlib.sha256(source.read_bytes()).hexdigest() == item['sha256'], f'input changed: {source}')
    require(set(report['tool_binaries']) == {'go', 'cargo', 'rustc'}, 'missing compiler tool binaries')
    require(bool(report['dependency_inputs']), 'registry dependency provenance missing')
    for item in [report['compiler'], *report['binaries'].values(),
                 *report['tool_binaries'].values(), *report['dependency_inputs']]:
        source = resolve(path.parent, item['path'])
        require(hashlib.sha256(source.read_bytes()).hexdigest() == item['sha256'], f'binary/compiler changed: {source}')
    require(set(report['binaries']) == {'odin', 'go', 'tokio', 'generator'}, 'missing host/generator binary')
    expected = set(itertools.product(('odin', 'go', 'tokio'), ('tcp', 'http1'),
                   (1024, 65536), ('cheap', 'mixed'), range(repetitions)))
    seen, summaries, groups = set(), [], {}
    for run in report['runs']:
        key = tuple(run[k] for k in ('runtime', 'protocol', 'payload', 'workload', 'repetition'))
        require(key in expected and key not in seen, 'unexpected/duplicate run')
        seen.add(key)
        ready = run['ready']
        for field in ('runtime', 'protocol', 'payload'):
            require(ready[field] == run[field], f'ready {field} mismatch')
        require(ready['workers'] == 2 and ready['initial_capacity'] == 32 and
                ready['max_connections'] == 64, 'ready capacity/worker mismatch')
        require([c['phase'] for c in run['cells']] == list(PHASES), 'missing/misordered phases')
        samples = read_jsonl(resolve(path.parent, run['samples_path']))
        require(set(r['role'] for r in samples) == {'host', 'generator'}, 'sample roles mismatch')
        last_end = -1
        for cell in run['cells']:
            phase = cell['phase']
            require(cell['connections'] == PHASES[phase], 'phase connection count mismatch')
            require(integer(cell['start_ns']) and integer(cell['end_ns']) and
                    last_end < cell['start_ns'] < cell['end_ns'], 'invalid phase bounds/order')
            last_end = cell['end_ns']
            ack, terminal = cell['measurement_start_ack'], cell['generator_summary']
            require(ack['phase'] == phase and cell['start_ns'] <= cell['measurement_start_ack_ns'] < cell['end_ns'],
                    'missing/mismatched measurement acknowledgement')
            go_start, go_end = terminal['measurement_start_ns'], terminal['measurement_end_ns']
            planned = budgets['duration_ms'] * 1_000_000
            require(integer(go_start) and integer(go_end) and go_end-go_start >= planned,
                    'invalid/truncated Go measurement window')
            require(ack['measurement_start_ns'] == go_start and ack['requested_duration_ns'] == planned,
                    'acknowledgement/terminal Go window mismatch')
            require(terminal['elapsed_ns'] == go_end-go_start == cell['measurement_elapsed_ns'],
                    'throughput denominator differs from actual Go window')
            require(not terminal.get('aborted', False), 'generator aborted measurement')
            for field in ('state_before', 'state_after'):
                validate_state(cell[field], run['runtime'], cell['connections'])
            raw_path = resolve(path.parent, cell['requests_path'])
            require(hashlib.sha256(raw_path.read_bytes()).hexdigest() == cell['requests_sha256'],
                    'raw requests changed')
            rows = read_jsonl(raw_path)
            require(all(go_start <= r['scheduled_ns'] <= r['start_ns'] <= go_start+planned and
                        r['end_ns'] <= go_end for r in rows), 'raw requests outside Go measurement window')
            measured = request_summary(rows,
                run['payload'], run['workload'], cell['measurement_elapsed_ns'])
            require(terminal['requests'] == measured['requests'] and
                    terminal['error_count'] == sum(measured['errors'].values()),
                    'terminal request/error counts differ from raw evidence')
            require(measured['error_rate'] <= budgets['max_error_fraction'], 'error stop budget exceeded')
            processes = {role: sample_summary(samples, role, run[f'{role}_pid'], cell['start_ns'], cell['end_ns'])
                         for role in ('host', 'generator')}
            row = dict(run_id=run['id'], phase=phase, **measured, processes=processes,
                       state_before=cell['state_before'], state_after=cell['state_after'])
            summaries.append(row)
            groups.setdefault(key[:-1] + (phase,), []).append(row)
        validate_growth(run)
        stopped = run['stopped']
        require(stopped['runtime'] == run['runtime'] and stopped['active_connections'] == 0 and
                stopped['clean_shutdown'] is True, 'unclean shutdown or outstanding connections')
    require(seen == expected, f'missing run cells: {len(expected-seen)}')
    variance = []
    for key, rows in sorted(groups.items()):
        metrics = {name: distribution([r[name] for r in rows])
            for name in ('throughput', 'p50_ns', 'p95_ns', 'p99_ns', 'error_rate')}
        for role in ('host', 'generator'):
            for name in ('cpu_one_core_percent', 'sampled_max_rss_bytes',
                         'sampled_max_physical_footprint_bytes', 'os_threads_max'):
                metrics[f'{role}.{name}'] = distribution([r['processes'][role][name] for r in rows])
        unavailable = {}
        for moment in ('state_before', 'state_after'):
            for name in (*OPAQUE, 'bookkeeping_storage_bytes', 'allocator_live_bytes',
                         'allocator_peak_live_bytes', 'allocator_backend_retained_bytes'):
                values = [r[moment].get(name) for r in rows]
                label = f'{moment}.{name}'
                if all(integer(v) for v in values):
                    metrics[label] = distribution(values)
                else:
                    unavailable[label] = sorted({r[moment]['metrics_not_applicable'].get(
                        name, 'not exposed by this runtime') for r in rows})
        variance.append(dict(cell=list(key), metrics=metrics, unavailable_metrics=unavailable))
    growths, comparisons = [], []
    for run in report['runs']:
        growths.append(dict(run_id=run['id'], **run['growth']))
        before, after = [next(r for r in summaries if r['run_id'] == run['id'] and r['phase'] == phase)
                         for phase in ('low1', 'drained_low1')]
        delta = {}
        for name in ('bookkeeping_storage_bytes', 'allocator_live_bytes', 'allocator_peak_live_bytes'):
            a, b = before['state_after'].get(name), after['state_after'].get(name)
            if integer(a) and integer(b):
                delta[name] = b-a
        comparisons.append(dict(run_id=run['id'],
            throughput_ratio=after['throughput']/before['throughput'] if before['throughput'] else None,
            p99_ratio=after['p99_ns']/before['p99_ns'] if before['p99_ns'] else None,
            host_sampled_max_rss_delta_bytes=after['processes']['host']['sampled_max_rss_bytes']-
                                           before['processes']['host']['sampled_max_rss_bytes'],
            owned_state_deltas=delta))
    return dict(acceptance=True, parity_claim=False, regression_claim=False,
                percentile_method='nearest-rank', latency_mode='closed-loop, no coordinated-omission correction',
                runs=len(seen), cells=len(summaries), measurements=summaries, variance=variance,
                growths=growths, low_load_after_growth=comparisons)


def validate_report(path):
    try:
        inspect_report(path)
        return []
    except (ValueError, KeyError, TypeError, OSError, ZeroDivisionError) as error:
        return [str(error)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    try:
        result = inspect_report(args.report)
    except (ValueError, KeyError, TypeError, OSError, ZeroDivisionError) as error:
        result = dict(acceptance=False, errors=[str(error)])
    text = json.dumps(result, indent=2) + '\n'
    if args.output:
        args.output.write_text(text)
    else:
        print(text, end='')
    raise SystemExit(0 if result['acceptance'] else 1)


if __name__ == '__main__':
    main()
