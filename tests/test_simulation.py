from datetime import datetime, timedelta, timezone
import unittest
from traceguard.etl import convert
from traceguard.simulation import validate_scenario

class SimulationValidationTests(unittest.TestCase):
    def setUp(self):
        self.records=[];self.actions=[];self.verify=[]
        def add(qpc,name,**payload):
            self.records.append(dict(qpc=qpc,pid=7,event_name=name,payload=payload,
                timestamp_utc=(datetime(2026,1,1,tzinfo=timezone.utc)+timedelta(milliseconds=qpc)).isoformat()))
        add(1,'Process/Start',ImageFileName='sim.exe')
        add(2,'Image/Load',FileName='C:\\sim.exe')
        # A setup event before the labeled phase must not enter model inputs.
        add(3,'FileIO/Write',IrpPtr=1,FileName='C:\\Lab\\setup.txt')
        add(4,'FileIO/OperationEnd',IrpPtr=1,NtStatus=0)
        for i in range(32):
            q=10+i*4;path='C:\\Lab\\f'+str(i);target=path+'.simulated'
            add(q,'FileIO/Write',IrpPtr=1,FileName=path)
            add(q+1,'FileIO/OperationEnd',IrpPtr=1,NtStatus=0)
            add(q+2,'FileIO/Rename',IrpPtr=1,FileObject=i+1,FileName=path)
            add(q+2,'FileIO/RenamePath',IrpPtr=1,FileObject=i+1,FileName=target)
            add(q+3,'FileIO/OperationEnd',IrpPtr=1,NtStatus=0)
            self.actions += [dict(action='write',path=path,target_path=None,qpc_before=q,qpc_after=q+1),
                             dict(action='rename',path=path,target_path=target,qpc_before=q+2,qpc_after=q+3)]
            self.verify.append(dict(path=path,target_path=target,original_exists=False,sha256='a'*64))
        add(150,'Process/Stop')
        self.normalized=convert(self.records)[0]
        self.meta=dict(label='simulation',count=32,pid=7,test_directory='C:\\Lab',image_path='C:\\sim.exe',
                       phase_start_qpc=9,phase_end_qpc=140,expected_sha256='a'*64)
    def check(self):return validate_scenario(self.records,self.normalized,self.meta,self.actions,self.verify)
    def test_all_actions_and_setup_exclusion(self):
        chosen,errors=self.check()
        self.assertEqual(errors,[]);self.assertEqual(len(chosen),64)
        self.assertFalse(any(e['path'].endswith('setup.txt') for e in chosen))
    def test_missing_event_rejected(self):
        self.normalized.pop()
        self.assertTrue(self.check()[1])
    def test_wrong_final_content_rejected(self):
        self.verify[0]['sha256']='b'*64
        self.assertTrue(self.check()[1])
    def test_restarted_pid_inside_phase_rejected(self):
        self.records.append(dict(self.records[0],qpc=50))
        self.assertTrue(self.check()[1])
    def test_simulation_cannot_be_called_real_malware(self):
        self.meta['label']='malware'
        with self.assertRaises(ValueError):self.check()
