"""Cooperative cancellation experiment on two explicitly registered fixture channels."""
import argparse
from pathlib import Path

from .live_ai import atomic_json, run
from .model import windows_path
from .native_suite import load
from .rename_replay import RenameWarning


class Responder:
    def __init__(self, transport):
        self.transport = transport
        self.rules = {mode: RenameWarning() for mode in ('observe', 'respond')}
        self.sent = set()

    def accept_warning(self, warning):
        for mode in self.rules:
            channel = self.transport / mode
            if mode in self.sent or not (channel / 'entry.json').exists():
                continue
            entry = load(channel / 'entry.json')
            root = windows_path(entry['root']) + '\\'
            if (warning['pid'] == entry['pid'] and warning['image_path'] == windows_path(entry['image'])
                    and all(e['path'].startswith(root) and e['target'].startswith(root) for e in warning['evidence'])):
                atomic_json(channel / 'signal.json', dict(nonce=entry['nonce'], pid=entry['pid'],
                            process_start_qpc=warning['process_start_qpc'], warning_id=warning['warning_id'],
                            frame_qpc=warning['frame_qpc']))
                self.sent.add(mode)

    def accept(self, item, tick):
        for mode, rule in self.rules.items():
            channel = self.transport / mode
            if mode in self.sent or not (channel / 'entry.json').exists():
                continue
            entry = load(channel / 'entry.json')
            if item['pid'] != entry['pid']:
                continue
            root = windows_path(entry['root']) + '\\'
            image = windows_path(entry['image'])
            subset = [e for e in item['events'] if windows_path(e['image_path']) == image
                      and e['path'].startswith(root) and e['target_path'] and e['target_path'].startswith(root)]
            rule.accept(dict(item, events=subset), tick)
            instance = item['pid'], item['process_start_qpc']
            if instance in rule.first:
                atomic_json(channel / 'signal.json', dict(nonce=entry['nonce'], pid=entry['pid'],
                            process_start_qpc=instance[1], window_id=item['window_id'], frame_qpc=tick))
                self.sent.add(mode)


def collect(project, out, *, early_complete=False, rapid=False):
    out.mkdir(exist_ok=False)
    state = dict(design=['AB','BA'], early_complete=early_complete, rapid=rapid, trials=[])
    atomic_json(out/'plan.json', state)
    for order in state['design']:
        directory, summary = run(project, project/'recordings/isolation-forest-v2-pilot',
                                 response_pair=order, early_complete=early_complete, rapid=rapid)
        state['trials'].append(dict(order=order, group=directory.name, failure=summary['failure']))
        atomic_json(out/'plan.json', state)
        if summary['failure']:
            raise ValueError(summary['failure'])
        import subprocess
        import sys
        command = r'& "\\Mac\Home\TraceGuard\scripts\windows\Verify-CooperativeFiles.ps1" -Id "' + directory.name + '"'
        subprocess.run([sys.executable, str(project/'scripts/windows/Run-ProjectCommand.py'), command], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--early-complete', action='store_true')
    parser.add_argument('--output', type=Path, default=Path('recordings/cooperative-pairs'))
    args = parser.parse_args()
    project = Path.cwd()
    collect(project, args.output, early_complete=args.early_complete)
    from .cooperative_report import summarize
    print(summarize(project, args.output))
