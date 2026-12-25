"""Run frozen ML on actual ETW arrivals delivered from the Parallels Windows guest."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PureWindowsPath
import subprocess
import sys
from tempfile import NamedTemporaryFile
import time

from .ml import predict_windows
from .rapid import RapidWarning
from .streaming import FeatureStream, StreamInvalid


def guest_script(project, name):
    """Quote a script in the Mac home folder shared with the Parallels guest."""
    relative = project.resolve().relative_to(Path.home().resolve())
    path = PureWindowsPath(r"\\Mac\Home", *relative.parts, "scripts", "windows", name)
    return "& '" + str(path).replace("'", "''") + "'"


class JsonlTail:
    """Read appended complete lines; a partial shared-folder write is not a JSON error."""
    def __init__(self, path):
        self.path, self.offset, self.partial = path, 0, b''

    def poll(self):
        if not self.path.exists():
            if self.offset:
                raise StreamInvalid('Transport file disappeared during capture')
            return []
        if self.path.stat().st_size < self.offset:
            raise StreamInvalid('Transport file was truncated')
        with self.path.open('rb') as stream:
            stream.seek(self.offset)
            chunk = stream.read(1024 * 1024)
        self.offset += len(chunk)
        pieces = (self.partial + chunk).split(b'\n')
        self.partial = pieces.pop()
        if max(map(len, pieces), default=0) > 32 * 1024 * 1024 or len(self.partial) > 32 * 1024 * 1024:
            raise StreamInvalid('Transport frame exceeds capacity')
        return [json.loads(line) for line in pieces if line.strip()]


class LiveFrames:
    def __init__(self, group_id, ready, lateness_seconds=3, completion_grace_seconds=1, early_complete=False,
                 rapid=False, prioritize=False, on_completed=None):
        self.group, self.ready = group_id, ready
        self.settings = dict(lateness_seconds=lateness_seconds, completion_grace_seconds=completion_grace_seconds)
        if on_completed is not None:
            self.settings['on_completed'] = on_completed
        self.early_complete = early_complete
        self.rapid = RapidWarning(ready['qpc_frequency'], ready['protected_root']) if rapid else None
        self.prioritize = prioritize
        self.new_warnings = []
        self.stream = None
        self.sequence = 0
        self.last_tick = None
        self.ended = False
        self.raw_count = 0
        self.failure = None

    def accept(self, frame):
        if self.failure is not None:
            raise StreamInvalid(self.failure)
        try:
            return self._accept(frame)
        except Exception as exc:
            self.failure = str(exc)
            raise

    def _accept(self, frame):
        if self.ended:
            raise StreamInvalid('Frame arrived after terminal frame')
        if frame.get('schema_version') != 1 or frame['sequence'] != self.sequence + 1:
            raise StreamInvalid('Missing, duplicate or unsupported transport frame')
        if frame.get('failure') is not None or frame.get('events_lost') != 0:
            raise StreamInvalid('Collector failed or reported ETW loss')
        if frame['kind'] not in ('batch', 'end'):
            raise StreamInvalid('Unknown transport frame kind')
        tick = frame['emitted_qpc']
        if self.last_tick is not None and tick < self.last_tick:
            raise StreamInvalid('Guest clock moved backwards')
        self.sequence += 1
        first = len(self.rapid.signals) if self.rapid else 0
        output = []
        for row in frame['events']:
            received = row['received_qpc']
            if received > tick or (self.last_tick is not None and received < self.last_tick):
                raise StreamInvalid('Event receipt is outside its transport frame interval')
            if self.stream is None:
                self.stream = FeatureStream(self.group, self.ready['protected_root'], self.ready['qpc_frequency'],
                                            row['qpc'], row['timestamp_utc'], rapid=self.rapid, **self.settings)
            output.extend(self.stream.push(row, received))
            self.raw_count += 1
        if self.stream is not None:
            output.extend(self.stream.advance(tick, early_complete=self.early_complete))
        for item in output:
            if item['window'] is not None:
                item['window']['metadata']['provenance'] = ['live_etw_shared_folder']
        if self.rapid:
            self.new_warnings = self.rapid.signals[first:]
            for warning in self.new_warnings:
                warning.update(frame_qpc=tick, sequence=self.sequence)
                if self.prioritize:
                    evidence = warning['evidence']
                    span = evidence[-1]['end_qpc'] - evidence[0]['end_qpc']
                    warning['priority'] = 'urgent' if 2 * span >= self.ready['qpc_frequency'] else 'review'
        self.last_tick = tick
        self.ended = frame['kind'] == 'end'
        return output


def atomic_json(path, value):
    content = json.dumps(value, allow_nan=False)
    temporary = NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, suffix='.tmp', delete=False)
    try:
        with temporary:
            temporary.write(content)
        Path(temporary.name).replace(path)
    finally:
        Path(temporary.name).unlink(missing_ok=True)


def fixture_identity(item):
    """Only mark windows wholly attributable to one fresh laboratory fixture."""
    import ntpath
    import re
    events = item['events']
    if not events:
        return None
    root = ntpath.dirname(events[0]['path'])
    if not re.fullmatch(r'c:\\traceguardlab\\protected\\simulation-[a-f0-9]{32}', root):
        return None
    for event in events:
        if (event['pid'] != item['pid'] or event['image_path'] != r'c:\traceguardlab\simulation\traceguard.simulation.exe'
                or ntpath.dirname(event['path']) != root
                or (event['target_path'] and ntpath.dirname(event['target_path']) != root)):
            return None
    return dict(pid=item['pid'], start_qpc=item['process_start_qpc'], root=root)


def run(project, model_dir, lateness_seconds=3, completion_grace_seconds=1, sustained=False, benign_suite=False,
        native_config=None, additional_utilities=False, response_pair=None, early_complete=False,
        rapid=False, prioritize=False, slow_control=False, comparison=None, trial_order=None, baseline_after=False,
        flush_ms=0, local=False):
    if type(flush_ms) is not int or flush_ms not in (0,5,10,25,50,100):
        raise ValueError('Unsupported ETW flush interval')
    if local:
        from .early.portable import verify
        local_hash = verify()
    quality = trial_order is not None and ('Q' in trial_order or 'E' in trial_order)
    if trial_order is not None and 'E' in trial_order and (not local or not flush_ms):
        raise ValueError('Early trial requires the verified local forest and a flush timer')
    if trial_order is not None and (sorted(trial_order) not in (list('FOS'), list('FOQ'), list('EFO')) or comparison is None or
                                    any((rapid, prioritize, sustained, benign_suite, response_pair, slow_control))):
        raise ValueError('Invalid supervised trial')
    if comparison is not None:
        from .study.models import frozen, score as compare_scores
        challengers, study = frozen(project, comparison)
        if quality:
            from .export_check import refit, decide
            challengers['refit'], training_info = refit(project)
        if model_dir.name != study['reference'] or not (trial_order or (prioritize and (sustained or benign_suite))):
            raise ValueError('Comparison requires the frozen v2 and the full notification suite')
    if prioritize and (not rapid or response_pair):
        raise ValueError('Priority classification requires notification-only rapid monitoring')
    if slow_control and not (prioritize and sustained):
        raise ValueError('Slow control requires the priority suite')
    if response_pair is not None and (response_pair not in ("AB", "BA") or benign_suite or sustained):
        raise ValueError("Invalid response experiment")
    if additional_utilities and (not benign_suite or sustained):
        raise ValueError("Additional utilities require a benign-only capture")
    if native_config is not None:
        if not benign_suite or set(native_config) != {"file_count", "file_bytes", "seed"}:
            raise ValueError("Native configuration requires benign suite and exact fixture fields")
        for key, low, high in (("file_count", 1, 256), ("file_bytes", 1024, 1048576), ("seed", 1, 2147483647)):
            value = native_config[key]
            if type(value) is not int or not low <= value <= high:
                raise ValueError("Invalid native fixture " + key)
    import joblib
    model_path = model_dir / 'model.joblib'
    digest = hashlib.sha256(model_path.read_bytes()).hexdigest()
    if digest != json.loads((model_dir / 'report.json').read_text())['model_sha256']:
        raise ValueError('Frozen local model checksum mismatch')
    bundle = joblib.load(model_path)
    run_id = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f')[:-3] + 'Z-liveai'
    directory = project / 'recordings' / run_id
    transport = directory / 'transport'
    (transport / 'predictions').mkdir(parents=True)
    command = guest_script(project, 'Capture-LiveAi.ps1') + ' -RunId "' + run_id + '"'
    if additional_utilities:
        command += ' -AdditionalUtilities'
    if flush_ms:
        command += ' -FlushMs ' + str(flush_ms)
    if local:
        command += ' -ForestHash ' + local_hash
    if sustained:
        command += ' -Sustained'
        if rapid:
            command += ' -Controls'
        if slow_control:
            command += ' -SlowControl'
        if comparison is not None:
            command += ' -StudyControl'
    if benign_suite:
        command += ' -BenignSuite'
    if native_config is not None:
        command += ' -FileCount {file_count} -FileBytes {file_bytes} -Seed {seed}'.format(**native_config)
    responder = None
    if trial_order:
        command += ' -TrialOrder ' + trial_order + (' -BaselineAfter' if baseline_after else '')
        import resource
        cpu_start = time.process_time()
    if response_pair is not None:
        from .cooperative import Responder
        responder = Responder(transport)
        command += ' -ResponsePair ' + response_pair
    log = (directory / 'launch.log').open('w')
    process = subprocess.Popen([sys.executable, str(project / 'scripts/windows/Run-ProjectCommand.py'), command],
                               stdout=log, stderr=subprocess.STDOUT, cwd=project)
    print('LIVE_AI_OUTPUT=' + str(directory), flush=True)
    tail = JsonlTail(transport / 'frames.jsonl')
    consumer = None
    predictions, windows = [], []
    failure = None
    start = time.monotonic()
    try:
        with (directory / 'ai-windows.jsonl').open('w') as window_log, (directory / 'ai-predictions.jsonl').open('w') as prediction_log:
            while True:
                new_frames = []
                if time.monotonic() - start > 100:
                    raise StreamInvalid('Live consumer timed out')
                if consumer is None and (transport / 'ready.json').exists():
                    try:
                        ready = json.loads((transport / 'ready.json').read_text())
                    except json.JSONDecodeError:
                        time.sleep(.02)
                        continue
                    consumer = LiveFrames(run_id, ready, lateness_seconds, completion_grace_seconds, early_complete,
                                          rapid, prioritize)
                if consumer is not None:
                    new_frames = tail.poll()
                    for frame in new_frames:
                        released = consumer.accept(frame)
                        for warning in consumer.new_warnings:
                            atomic_json(transport / 'predictions' / (warning['warning_id'] + '.json'), warning)
                            if responder:
                                responder.accept_warning(warning)
                            print(json.dumps(dict(warning_id=warning['warning_id'], pid=warning['pid'],
                                                  priority=warning.get('priority', 'unclassified'),
                                                  provisional=True)), flush=True)
                        for item in released:
                            window_id = '%06d' % (len(windows) + 1)
                            item['window_id'] = window_id
                            windows.append(item)
                            if responder and not rapid:
                                responder.accept(item, frame['emitted_qpc'])
                            window_log.write(json.dumps(item) + '\n')
                            window_log.flush()
                            if not item['quality']['eligible_for_model']:
                                continue
                            began = time.perf_counter_ns()
                            score = predict_windows(bundle, [item['window']])[0]
                            if comparison is not None:
                                score['comparison'] = compare_scores(challengers, study, [item])[0]
                            if quality:
                                candidate = score['comparison'].pop('refit')
                                score['quality'] = decide(item, score['comparison']['forest'], candidate, transport)
                            if trial_order:
                                identity = fixture_identity(item)
                                if identity:
                                    score['trial'] = identity
                            prediction = dict(prediction_id=window_id, metadata=item['window']['metadata'],
                                              deadline_qpc=item['deadline_qpc'], released_qpc=item['emitted_qpc'],
                                              model_sha256=digest, response='notification_only',
                                              host_inference_ms=(time.perf_counter_ns() - began) / 1e6, **score)
                            predictions.append(prediction)
                            prediction_log.write(json.dumps(prediction) + '\n')
                            prediction_log.flush()
                            atomic_json(transport / 'predictions' / (window_id + '.json'), prediction)
                            notice = dict(prediction_id=window_id, **score)
                            if prioritize and score['is_anomaly']:
                                notice.update(priority='urgent', provisional=True)
                            print(json.dumps(notice), flush=True)
                    if consumer.ended:
                        if tail.partial or tail.offset != tail.path.stat().st_size:
                            raise StreamInvalid('Incomplete data follows terminal frame')
                        if consumer.stream and consumer.stream.windows:
                            raise StreamInvalid('Capture ended with open windows')
                        break
                if process.poll() is not None and not new_frames and (
                        not tail.path.exists() or tail.offset >= tail.path.stat().st_size):
                    # Windows exits only after publishing end and copying diagnostics.
                    if consumer is None or not consumer.ended:
                        raise StreamInvalid('Guest exited without a complete terminal frame')
                time.sleep(.003 if flush_ms else .02)
    except Exception as exc:
        failure = str(exc)
        print('LIVE_AI_FAILURE=' + failure, flush=True)
    finally:
        try:
            code = process.wait(timeout=55)
        except subprocess.TimeoutExpired:
            code = None
            failure = failure or 'Guest command did not finish after consumer stopped'
        log.close()
    if code != 0:
        failure = failure or 'Guest capture command failed: ' + str(code)
    unchanged = hashlib.sha256(model_path.read_bytes()).hexdigest() == digest
    if not unchanged:
        failure = failure or 'Frozen model changed during capture'
    summary = dict(group_id=run_id, live=True, model_sha256=digest, model_refit=False,
                   sustained_workload=sustained, response_pair=response_pair,
                   benign_suite=benign_suite, native_config=native_config, additional_utilities=additional_utilities,
                   streaming_settings=dict(lateness_seconds=lateness_seconds, completion_grace_seconds=completion_grace_seconds),
                   model_unchanged=unchanged, failure=failure, predictions_revoked=failure is not None,
                   windows=len(windows), predictions=len(predictions),
                   terminal_frame_received=bool(consumer and consumer.ended),
                   frames=consumer.sequence if consumer else 0,
                   raw_events=consumer.raw_count if consumer else 0,
                   streaming_stats=dict(consumer.stream.stats) if consumer and consumer.stream else {},
                   pending_windows_at_end=len(consumer.stream.windows) if consumer and consumer.stream else 0)
    if early_complete:
        summary['streaming_settings']['early_complete'] = True
    if rapid:
        summary['streaming_settings']['rapid'] = True
        summary['warnings'] = len(consumer.rapid.signals) if consumer else 0
    if prioritize:
        summary['streaming_settings']['prioritize'] = True
    if comparison is not None:
        summary['comparison'] = study['id']
    if flush_ms:
        summary['flush_ms'] = flush_ms
    if local:
        summary['local_forest'] = local_hash
    if trial_order:
        summary.update(trial_order=trial_order, baseline_after=baseline_after,
                       host_cpu_ms=(time.process_time()-cpu_start)*1000,
                       host_process_peak_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        if quality:
            summary['quality_train'] = training_info
    atomic_json(directory / 'consumer-summary.json', summary)
    print(json.dumps(summary), flush=True)
    return directory, summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', type=Path, default=Path.cwd())
    parser.add_argument('--model', type=Path, default=Path('recordings/isolation-forest-v1'))
    parser.add_argument('--lateness-seconds', type=int, choices=(1,2,3), default=3)
    parser.add_argument('--completion-grace-seconds', type=int, choices=(0,1), default=1)
    parser.add_argument('--early-complete', action='store_true', help='Release complete windows at a guest tick')
    parser.add_argument('--rapid', action='store_true', help='Experimental ordered stream with provisional warnings')
    parser.add_argument('--prioritize', action='store_true', help='Rapid warnings with urgency classification')
    parser.add_argument('--sustained', action='store_true')
    parser.add_argument('--benign-suite', action='store_true')
    args = parser.parse_args()
    if args.sustained and args.benign_suite:
        parser.error('Choose one workload suite')
    directory, summary = run(args.project.resolve(), args.model.resolve(), args.lateness_seconds,
                             args.completion_grace_seconds, args.sustained, args.benign_suite,
                             early_complete=args.early_complete or args.rapid or args.prioritize,
                             rapid=args.rapid or args.prioritize, prioritize=args.prioritize)
    if summary['failure']:
        return 1
    from .live_ai_report import evaluate, print_audit
    return print_audit(evaluate(directory, args.model.resolve()))


if __name__ == '__main__':
    raise SystemExit(main())
