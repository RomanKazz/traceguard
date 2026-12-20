import unittest
from traceguard.sequences import sequence_features
from test_features import row


def event(second, action='write', **kwargs):
    return row(time='2026-01-01T00:00:%06.3fZ' % second, action=action, **kwargs)['event']


class SequenceTests(unittest.TestCase):
    def test_write_then_rename_pairs_by_path(self):
        result = sequence_features([event(1), event(1.1, 'rename', target='C:\\b.txt')])
        self.assertEqual(result['write_rename_pairs'], 1)
        self.assertEqual(result['pairs_without_observed_create'], 1)

    def test_temporary_creation_is_observation_not_filename_heuristic(self):
        result = sequence_features([event(.5, 'create'), event(1), event(1.1, 'rename', target='C:\\b.txt')])
        self.assertEqual(result['pairs_with_observed_create'], 1)
        self.assertEqual(result['peak_paths_without_observed_create'], 0)

    def test_reverse_order_and_equal_timestamp_do_not_pair(self):
        for time in (1, 1.1):
            result = sequence_features([event(time), event(1, 'rename', target='C:\\b.txt')])
            self.assertEqual(result['write_rename_pairs'], 0)

    def test_process_lifetimes_never_mix(self):
        result = sequence_features([event(1), event(1.1, 'rename', target='C:\\b.txt', start='2026-01-01T00:00:00.500Z')])
        self.assertEqual(result['write_rename_pairs'], 0)

    def test_unrelated_paths_never_pair(self):
        result = sequence_features([event(1), event(1.1, 'rename', path='C:\\different.txt', target='C:\\b.txt')])
        self.assertEqual(result['write_rename_pairs'], 0)

    def test_failed_or_unknown_operations_break_sequence(self):
        for status in (False, None):
            result = sequence_features([event(1), event(1.05, success=status), event(1.1, 'rename', target='C:\\b.txt')])
            self.assertEqual(result['write_rename_pairs'], 0)

    def test_delete_or_recreation_invalidates_previous_write(self):
        for action in ('delete', 'create'):
            result = sequence_features([event(1), event(1.05, action), event(1.1, 'rename', target='C:\\b.txt')])
            self.assertEqual(result['write_rename_pairs'], 0)

    def test_pair_interval_is_bounded(self):
        self.assertEqual(sequence_features([event(1), event(3, 'rename', target='C:\\b.txt')])['write_rename_pairs'], 1)
        self.assertEqual(sequence_features([event(1), event(3.001, 'rename', target='C:\\b.txt')])['write_rename_pairs'], 0)

    def test_burst_counts_distinct_sources_within_interval(self):
        events = []
        for i in range(4):
            events += [event(1 + i * .1, path='C:\\%d.txt' % i),
                       event(1.05 + i * .1, 'rename', path='C:\\%d.txt' % i, target='C:\\%d.done' % i)]
        self.assertTrue(sequence_features(events)['exploratory_rule_alert'])
        separated = [event(1), event(1.1, 'rename', target='C:\\b.txt'),
                     event(4, path='C:\\c.txt'), event(4.1, 'rename', path='C:\\c.txt', target='C:\\d.txt')]
        self.assertEqual(sequence_features(separated)['peak_distinct_paths'], 1)

    def test_renamed_target_does_not_inherit_source_write(self):
        result = sequence_features([event(1), event(1.1, 'rename', target='C:\\b.txt'),
                                    event(1.2, 'rename', path='C:\\b.txt', target='C:\\c.txt')])
        self.assertEqual(result['write_rename_pairs'], 1)

    def test_invalid_interval_rejected(self):
        for interval in (0, -1, True, float('nan'), float('inf')):
            with self.assertRaises(ValueError): sequence_features([], interval)
