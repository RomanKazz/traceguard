import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from traceguard.collection_v2 import collect, selected_windows, validate_plan


PLAN = json.loads((Path(__file__).resolve().parents[1] / 'experiments/benign_v2_collection.json').read_text())


class CollectionV2Tests(unittest.TestCase):
    def test_reused_seed_or_missing_split_rejected(self):
        plan = copy.deepcopy(PLAN)
        plan['profiles'][1]['seed'] = plan['profiles'][0]['seed']
        with self.assertRaises(ValueError): validate_plan(plan)
        plan = copy.deepcopy(PLAN)
        plan['profiles'] = [p for p in plan['profiles'] if p['split'] != 'test']
        with self.assertRaises(ValueError): validate_plan(plan)

    def test_assignment_precedes_capture_and_failure_is_not_silently_retried(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            plan = root / 'plan.json'
            plan.write_text(json.dumps(PLAN))
            output = root / 'output'
            def fail(*args, **kwargs):
                saved = json.loads((output / 'collection.json').read_text())
                self.assertEqual(saved['attempts'][0]['split'], 'train')
                self.assertEqual(saved['attempts'][0]['status'], 'started')
                raise ValueError('controlled capture failure')
            with patch('traceguard.collection_v2.run', side_effect=fail) as capture:
                with self.assertRaises(ValueError): collect(root, plan, output)
                with self.assertRaises(ValueError): collect(root, plan, output)
                self.assertEqual(capture.call_count, 1)

    def test_final_test_is_not_collected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            plan_path = root / 'plan.json'
            plan_path.write_text(json.dumps(PLAN))
            # Successful earlier profiles are resumed; final profiles stay untouched.
            import hashlib
            state = dict(plan_sha256=hashlib.sha256(plan_path.read_bytes()).hexdigest(),
                         attempts=[dict(profile_id=p['id'], status='validated', sha256={})
                                   for p in PLAN['profiles'] if p['split'] != 'test'])
            (root / 'collection.json').write_text(json.dumps(state))
            with patch('traceguard.collection_v2.run') as capture:
                collect(root, plan_path, root)
                capture.assert_not_called()

    def test_invalid_capture_cannot_export_windows(self):
        with self.assertRaises(ValueError):
            selected_windows(Path('/unused'), PLAN['profiles'][0],
                             dict(validation_passed=True, all_reference_windows_scored=False))

    def test_foreign_process_excluded_and_fixture_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            profile = PLAN['profiles'][0]
            metadata = dict(file_count=profile['file_count'], file_bytes=profile['file_bytes'], fixture_seed=profile['seed'])
            (root / 'native-metadata.json').write_text(json.dumps(metadata))
            (root / 'native-audit.json').write_text(json.dumps(dict(scenarios=[
                dict(process_instance=str(i), scenario=str(i)) for i in range(3)])))
            rows = [dict(quality=dict(eligible_for_model=True), window=dict(metadata=dict(process_instance=str(i))))
                    for i in range(4)]
            (root / 'ai-windows.jsonl').write_text('\n'.join(json.dumps(r) for r in rows))
            report = dict(validation_passed=True, all_reference_windows_scored=True)
            self.assertEqual(len(selected_windows(root, profile, report)), 3)
            metadata['fixture_seed'] += 1
            (root / 'native-metadata.json').write_text(json.dumps(metadata))
            with self.assertRaises(ValueError): selected_windows(root, profile, report)
