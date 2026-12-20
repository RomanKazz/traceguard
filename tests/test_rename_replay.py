import unittest

from traceguard.rename_replay import RenameWarning
from test_features import row


def item(paths, sec=1, start=10, eligible=True):
    events = [row(f'2026-01-01T00:00:{sec:02d}Z', action='rename',
                  path='C:\\' + p, target='C:\\renamed-' + p)['event'] for p in paths]
    return dict(pid=7, process_start_qpc=start, events=events, quality=dict(eligible_for_model=eligible))


class RenameReplayTests(unittest.TestCase):
    def test_counts_distinct_paths_across_windows_at_publication_time(self):
        rule = RenameWarning()
        rule.accept(item('aabc'), 100)
        self.assertFalse(rule.first)
        rule.accept(item('d', 3), 204)
        rule.accept(item('e', 4), 300)
        self.assertEqual(rule.first, {(7, 10): 204})

    def test_old_window_and_reused_pid_cannot_complete_burst(self):
        rule = RenameWarning()
        rule.accept(item('abc'), 100)
        rule.accept(item('d', start=11), 110)
        rule.accept(item('d', sec=4), 400)
        self.assertFalse(rule.first)

    def test_rejected_window_breaks_pending_evidence(self):
        rule = RenameWarning()
        rule.accept(item('abc'), 100)
        rule.accept(item('d', eligible=False), 110)
        rule.accept(item('e'), 120)
        self.assertFalse(rule.first)
