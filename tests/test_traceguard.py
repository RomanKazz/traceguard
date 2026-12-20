import unittest

from traceguard.engine import RuleEngine
from traceguard.model import FileEvent
from traceguard.policy import Policy


HASH_ALLOWED = "1" * 64
HASH_UNKNOWN = "2" * 64


def make_event(second, pid=100, start="2026-11-04T10:00:00Z", path="C:\\Lab\\Protected\\a.txt",
               image_hash=HASH_UNKNOWN, action="write", target_path=None, success=True):
    raw = {
        "timestamp_utc": "2026-11-04T10:00:{:02d}Z".format(second),
        "pid": pid,
        "process_start_utc": start,
        "image_path": "C:\\Apps\\Sample.exe",
        "image_sha256": image_hash,
        "action": action,
        "path": path,
        "source": "test",
        "success": success,
    }
    if target_path is not None:
        raw["target_path"] = target_path
    return FileEvent.from_dict(raw)


class TraceguardTests(unittest.TestCase):
    def setUp(self):
        self.policy = Policy.from_dict({
            "protected_roots": ["C:\\Lab\\Protected"],
            "allowed_image_sha256": [HASH_ALLOWED],
            "burst_file_count": 3,
            "burst_window_seconds": 10,
        })
        self.engine = RuleEngine(self.policy)

    def test_path_boundary_and_case(self):
        self.assertEqual([], self.engine.process(make_event(1, path="C:\\Lab\\ProtectedBackup\\a.txt")))
        alerts = self.engine.process(make_event(2, path="c:\\lab\\protected\\a.txt"))
        self.assertEqual(["policy_violation"], [a.rule for a in alerts])

    def test_allowed_image_and_burst(self):
        rules = []
        for i, name in enumerate(("a.txt", "b.txt", "c.txt"), start=1):
            rules += [a.rule for a in self.engine.process(
                make_event(i, path="C:\\Lab\\Protected\\" + name, image_hash=HASH_ALLOWED))]
        self.assertEqual(["mass_change"], rules)

    def test_pid_reuse_does_not_mix_processes(self):
        first = make_event(1)
        second = make_event(2, start="2026-11-04T10:00:02Z")
        self.assertNotEqual(first.process_instance, second.process_instance)
        self.assertEqual(1, len(self.engine.process(first)))
        self.assertEqual(1, len(self.engine.process(second)))

    def test_failed_operation_is_ignored(self):
        self.assertEqual([], self.engine.process(make_event(1, success=False)))

    def test_burst_rearms_before_new_path_reaches_threshold_again(self):
        times = []
        for t, name in [(1,'a'), (3,'b'), (4,'c'), (11,'c'), (12,'d'), (13,'e')]:
            alerts = self.engine.process(make_event(t, path='C:\\Lab\\Protected\\' + name))
            if any(a.rule == 'mass_change' for a in alerts):
                times.append(t)
        self.assertEqual(times, [4, 12])

    def test_repeated_paths_refresh_their_expiry_and_do_not_inflate_count(self):
        for t, name in [(1,'a'), (2,'b'), (10,'a')]:
            self.assertFalse(self.engine.process(make_event(
                t, path='C:\\Lab\\Protected\\' + name, image_hash=HASH_ALLOWED)))
        alerts = self.engine.process(make_event(12, path=r'C:\Lab\Protected\c', image_hash=HASH_ALLOWED))
        self.assertEqual([a.rule for a in alerts], ['mass_change'])

    def test_unsorted_input_fails_instead_of_counting_future_actions(self):
        self.engine.process(make_event(5))
        with self.assertRaisesRegex(ValueError, 'chronological'):
            self.engine.process(make_event(4))

    def test_rename_into_protected_directory(self):
        alerts = self.engine.process(make_event(
            1, path="C:\\Temp\\a.txt", action="rename",
            target_path="C:\\Lab\\Protected\\a.txt"))
        self.assertEqual(["policy_violation"], [a.rule for a in alerts])

    def test_missing_timezone_rejected(self):
        with self.assertRaisesRegex(ValueError, "UTC offset"):
            make_event(1, start="2026-11-04T10:00:00")

    def test_drive_relative_path_rejected(self):
        with self.assertRaisesRegex(ValueError, "drive or UNC share"):
            make_event(1, path="\\Lab\\Protected\\a.txt")

    def test_rename_counts_one_file(self):
        self.engine.process(make_event(
            1, action="rename", path="C:\\Lab\\Protected\\a.txt",
            target_path="C:\\Lab\\Protected\\a.locked", image_hash=HASH_ALLOWED))
        alerts = self.engine.process(make_event(
            2, path="C:\\Lab\\Protected\\b.txt", image_hash=HASH_ALLOWED))
        self.assertEqual([], alerts)


if __name__ == "__main__":
    unittest.main()
