"""Generate the offline study dashboard, without raw identifiers or file paths."""
import json
from pathlib import Path
from statistics import median

from .native_suite import load

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT/'docs/TraceGuard_results.html'


def render(study, quality):
    trials = study['sessions']
    rows = []
    for trial in trials:
        rows.append(dict(order=trial['order'], modes=trial['modes'], errors=trial['false_alarms']))
    checked = quality['sessions']
    first = [s['cases']['O']['latency_ms']['checked'] for s in checked if 'checked' in s['cases']['O']['timely']]
    payload = dict(trials=rows, rejected=len(study['attempts'])-len(rows),
                   quality=dict(**quality['summary'], rejected=len(quality['attempts'])-len(checked),
                                median_ms=median(first) if first else None),
                   saved=study['summary']['saved'], overhead=study['summary']['overhead_percent'],
                   delay={key:median(t['modes'][key]['lifetime_ms'] for t in trials) for key in 'FS'})
    inline = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(',', ':')).replace('<', '\\u003c')
    template = Path(__file__).with_name('results_page.html').read_text(encoding='utf-8')
    return template.replace('@@DATA@@', inline)


def verify():
    from .study.models import require
    study = load(ROOT/'recordings/supervised-v1/report.json')
    quality = load(ROOT/'recordings/quality-v1/report.json')
    require(render(study, quality) == PAGE.read_text(encoding='utf-8'), 'Stale results page')


if __name__ == '__main__':
    PAGE.write_text(render(load(ROOT/'recordings/supervised-v1/report.json'),
                           load(ROOT/'recordings/quality-v1/report.json')), encoding='utf-8')
    print(PAGE)
