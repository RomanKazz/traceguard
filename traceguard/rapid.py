"""Provisional warnings on confirmed file operations in an ordered ETW session."""
from collections import OrderedDict, defaultdict
import ntpath

from .model import windows_path


class RapidWarning:
    """Keep short chains of completed operations, isolated by process lifetime."""

    def __init__(self, frequency, root):
        self.interval = 2 * frequency
        self.prefix = windows_path(root) + '\\'
        self.chains = OrderedDict()
        self.bursts = defaultdict(OrderedDict)
        self.warned = set()
        self.signals = []

    def complete(self, item, tick):
        process, action = item['process'], item['action']
        if not process or not action or len(process['paths']) != 1:
            return
        row = item['event']
        payload = row['payload']
        try:
            path = windows_path(payload.get('FileName'))
        except ValueError:
            return
        if not path.startswith(self.prefix):
            return
        instance = (row['pid'], process['qpc'])
        if instance in self.warned:
            return
        key = instance, path
        cutoff = tick - self.interval
        while self.chains and next(iter(self.chains.values()))['opened'] < cutoff:
            self.chains.popitem(last=False)
        if item['ambiguous'] or item['status'] != 0 or action == 'delete':
            self.chains.pop(key, None)
            return
        obj = payload.get('FileObject')
        if action == 'create':
            # A later open for renaming does not erase the preceding write.
            if item['extra'] != 1:
                self.chains.pop(key, None)
            if item['extra'] == 3 and obj:
                self.chains[key] = dict(opened=tick, obj=obj, written=None)
            return
        chain = self.chains.get(key)
        if not chain:
            return
        if action == 'write':
            if obj == chain['obj'] and row['qpc'] >= chain['opened'] and (item['extra'] or 0) > 0:
                chain['written'] = tick
            else:
                self.chains.pop(key)
            return
        self.chains.pop(key)
        if action != 'rename' or chain['written'] is None or row['qpc'] < chain['written']:
            return
        try:
            target = windows_path(item['target'])
        except ValueError:
            return
        if not target.startswith(self.prefix) or ntpath.splitext(path)[1] == ntpath.splitext(target)[1]:
            return
        evidence = self.bursts[instance]
        while evidence and next(iter(evidence.values()))['end_qpc'] < cutoff:
            evidence.popitem(last=False)
        evidence[path] = dict(path=path, target=target, write_qpc=chain['written'], end_qpc=tick)
        evidence.move_to_end(path)
        if len(evidence) == 4:
            self.warned.add(instance)
            self.signals.append(dict(warning_id='rapid-%06d' % (len(self.signals) + 1),
                                     pid=row['pid'], process_start_qpc=process['qpc'],
                                     image_path=next(iter(process['paths'])), evidence=list(evidence.values())))
