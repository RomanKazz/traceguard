"""Reproduce the published experiments locally, without rewriting the recordings."""
import json
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
import unittest

from . import (benchmark_report, benign_holdout, cooperative_report, live_ai_report,
               ml, ml_v2, policy_compare, priority_trials, public_api_benchmark, rapid_report, rename_replay, threat_traces,
               timing_trials, utility_transfer)
from .collection_v2 import digest
from .native_suite import load


def check(condition, message):
    if not condition:
        raise ValueError(message)


def check_models(project):
    root = project / 'recordings'
    with TemporaryDirectory() as temp:
        v1 = Path(temp) / 'isolation-forest-v1'
        v2 = Path(temp) / 'isolation-forest-v2-pilot'
        ml.run(root, root / 'features-1s', project / 'experiments/isolation_forest_v1.json', v1)
        ml_v2.run(project, v2)
        for path in (v1, v2):
            original = root / path.name
            expected = load(original / 'report.json')
            actual = load(path / 'report.json')
            check(digest(original / 'model.joblib') == expected['model_sha256'], path.name + ' model changed')
            check(all(actual[k] == expected[k] for k in ('metrics', 'decision_threshold'))
                  and ml_v2.read_rows(path / 'predictions.jsonl') == ml_v2.read_rows(original / 'predictions.jsonl'),
                  path.name + ' predictions changed')
            print(f'{path.name} — оценки и порог совпадают', flush=True)


def check_experiments(project):
    root = project / 'recordings'
    check(benign_holdout.experiment(project, save=False), 'Incomplete benign holdout')
    check(utility_transfer.experiment(project, save=False), 'Incomplete utility transfer')
    check(rename_replay.summarize(root) == load(root / 'v2-live-timing/rename-replay.json'),
          'Rename warning results changed')
    for folder in ('v2-live-timing', 'early-timing'):
        report = timing_trials.summarize(root, root / folder, save=False)
        check(report['validated'] == report['planned'] and report == load(root / folder / 'report.json'), folder)
    for folder in ('cooperative-pairs', 'cooperative-early'):
        pairs = cooperative_report.summarize(project, root / folder, save=False)
        check(pairs == load(root / folder / 'report.json')['pairs'], folder)
    for group in ('20261215T212905611Z-liveai', '20261215T213010470Z-liveai'):
        audit = live_ai_report.evaluate(root / group, root / 'isolation-forest-v2-pilot', save=False)
        check(audit['validation_passed'] and audit['all_reference_windows_scored']
              and audit == load(root / group / 'live-ai-report.json'), group)
    overhead = root / '20261126T221703861Z-overhead'
    report = benchmark_report.evaluate(overhead, save=False)
    check(report['validation_passed'] and report == load(overhead / 'benchmark-report.json'), 'Collector overhead')
    print('Проверены обычные программы, задержки, парные запуски и ресурсы сборщика', flush=True)


def check_warnings(project):
    root = project / 'recordings'
    for folder, experiment in [('rapid-v1', rapid_report), ('priority-v1', priority_trials)]:
        result = experiment.summarize(project, root / folder)
        check(result == load(root / folder / 'report.json'), 'Warning trial results differ for ' + folder)
        if folder == 'rapid-v1':
            check(result['pairs'] == load(root / folder / 'pairs/report.json')['pairs'], 'Rapid pairs differ')
        print(f'{folder} — квитанции Windows совпадают. '
              f'Критерии опыта выполнены {sum(result["criteria"].values())} из {len(result["criteria"])}',
              flush=True)


def check_replay(root):
    records = load(root / 'early-timing/replay.json')
    check(len(records) == len({row['group_id'] for row in records}) == 18, 'Incomplete replay set')
    savings = []
    for row in records:
        current = policy_compare.compare(root / row['group_id'], save=False)
        # JSON stores composite window keys as arrays.
        check(json.loads(json.dumps(current)) == row, 'Replay differs for ' + row['group_id'])
        check(all(p['full_parity'] for p in current['policies'] if p['mode'] in ('fixed', 'early')),
              'Incomplete replay for ' + row['group_id'])
        savings.extend(current['early_frame_savings_ms'])
    print(f'Повтор ETW — {len(records)} сеансов, {len(savings)} окон, медиана выигрыша {median(savings):.1f} мс',
          flush=True)


def check_public(root):
    check(threat_traces.experiment() == load(root / 'threat-traces/report.json'), 'Threat trace results changed')
    folder = root / 'public-api-benchmark'
    original = load(folder / 'report.json')
    actual = public_api_benchmark.experiment(folder / 'oliveira-v1.zip')
    for report in (original, actual):
        for split in ('distinct_sequences', 'disjoint_prefixes_20'):
            for model in report[split]['models'].values():
                model.pop('test_batch_seconds', None)
    check(original == actual, 'Public API benchmark differs')
    print('Результаты по опубликованным трассам совпадают')


def main():
    project = Path(__file__).resolve().parents[1]
    tests = unittest.defaultTestLoader.discover(str(project / 'tests'))
    outcome = unittest.TextTestRunner(verbosity=0).run(tests)
    if not outcome.wasSuccessful() or not outcome.testsRun:
        return 1
    check_models(project)
    check_experiments(project)
    check_warnings(project)
    from .study.__main__ import verify as check_comparison
    check_comparison(project)
    check_replay(project / 'recordings')
    check_public(project / 'recordings')
    from .supervised import report as supervised_report
    from .quality_report import report as quality_report
    from .results_page import verify as check_page
    supervised_report(project/'recordings/supervised-v1', verify=True)
    quality_report()
    from .early.report import report as early_report
    from .early.sweep import run as sweep_windows
    sweep_windows(verify=True)
    early_report(verify=True)
    from .early.page import verify as check_early_page
    check_early_page()
    from .context.__main__ import check as check_context
    check_context(retrain=True, local=True)
    from .context.benign import report as check_benign
    check_benign(local=True)
    from .context.exports import report as check_exports
    check_exports(local=True, retrain=True)
    from . import reprod, reprod_extension
    reprod.check()
    reprod_extension.extra_check(reprod_extension.check())
    from .activity.__main__ import check as activity_check
    activity_check(retrain=True, local=True)
    from .context.write_study import check as write_check
    write_check(refit=True, local=True)
    check_page()
    print('Проверка завершена успешно')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
