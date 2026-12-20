from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from traceguard.cooperative import Responder
from traceguard.live_ai import atomic_json
from traceguard.native_suite import load
from test_rename_replay import item


class CooperativeTests(unittest.TestCase):
    def test_only_registered_fixture_receives_first_signal(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            receiver = Responder(root)
            channel = root/'respond'
            channel.mkdir()
            entry = dict(root='C:\\lab', image='C:\\app.exe', pid=7, nonce='one-time')
            atomic_json(channel/'entry.json', entry)
            packet = item('abcd')
            packet['window_id'] = '000001'
            # These events initially lie outside the registered root.
            receiver.accept(packet, 100)
            self.assertFalse((channel/'signal.json').exists())
            for event in packet['events']:
                event['path'] = event['path'].lower().replace('c:\\', 'c:\\lab\\')
                event['target_path'] = event['target_path'].lower().replace('c:\\', 'c:\\lab\\')
            receiver.accept(dict(packet, pid=9), 110)
            receiver.accept(dict(packet, quality={'eligible_for_model':False}), 115)
            self.assertFalse((channel/'signal.json').exists())
            receiver.accept(packet, 120)
            receiver.accept(packet, 200)
            self.assertEqual(load(channel/'signal.json'), dict(nonce='one-time', pid=7, process_start_qpc=10,
                                                              window_id='000001', frame_qpc=120))
            self.assertFalse((root/'observe/signal.json').exists())
