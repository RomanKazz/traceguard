"""Reproduce the controlled study. No VM access unless explicitly collecting."""
import argparse
import json
from pathlib import Path

from ..live_ai import atomic_json
from .models import freeze, require
from .report import compare


def render(result):
    template = Path(__file__).with_name('view.html').read_text(encoding='utf-8')
    public = {k:v for k,v in result.items() if k not in ('train', 'excluded')}
    groups = {}
    public['cases'] = [dict({k:v for k,v in case.items() if k not in ('group','pid')},
                            group=groups.setdefault(case['group'], len(groups)+1))
                       for case in result['cases']]
    public['train_windows'] = result['train']['windows']
    content = json.dumps(public, ensure_ascii=False, allow_nan=False, separators=(',', ':'))
    return template.replace('@@DATA@@', content.replace('<', '\\u003c'))


def verify(project):
    out = project/'recordings/comparison-v1'
    result = compare(project, out)
    from ..native_suite import load
    require(result == load(out/'report.json'), 'Comparison changed')
    require(render(result) == (project/'docs/TraceGuard_demo.html').read_text(encoding='utf-8'), 'Demo is stale')
    print(f"Сравнение — {result['sessions']} сеансов, {len(result['cases'])} запусков. Демонстрация совпадает.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('freeze', 'capture', 'report'))
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[2]
    out = args.output or project/'recordings/comparison-v1'
    if args.action == 'freeze':
        print(freeze(project, out))
    elif args.action == 'capture':
        from .capture import collect
        collect(project, out)
    else:
        result = compare(project, out)
        page = out/'demo.html' if args.output else project/'docs/TraceGuard_demo.html'
        page.write_text(render(result), encoding='utf-8')
        atomic_json(out/'report.json', result)
        print(json.dumps(result['methods'], indent=2))
        print(page)


if __name__ == '__main__':
    main()
