import unittest
from traceguard.etl import convert

def event(qpc, name, pid=7, **payload):
    return dict(qpc=qpc,event_name=name,pid=pid,timestamp_utc='2026-01-01T00:00:%02dZ' % qpc,payload=payload)

def identity(qpc=1,pid=7):
    return [event(qpc,'Process/Start',pid,ImageFileName='app.exe',UniqueProcessKey=qpc),
            event(qpc+1,'Image/Load',pid,FileName='C:\\app.exe')]

class EtlTests(unittest.TestCase):
    def test_success_and_rename(self):
        rows = identity()+[event(3,'FileIO/Rename',IrpPtr=1,FileObject=2,FileName='C:\\a'),
            event(4,'FileIO/RenamePath',IrpPtr=1,FileObject=2,FileName='C:\\b'),
            event(5,'FileIO/OperationEnd',IrpPtr=1,NtStatus=0)]
        output,_ = convert(rows)
        self.assertEqual(output[0]['target_path'],'c:\\b')
        self.assertTrue(output[0]['success'])
    def test_irp_reused_after_completion(self):
        rows = identity()+[event(3,'FileIO/Write',IrpPtr=1,FileName='C:\\a'),
            event(4,'FileIO/OperationEnd',IrpPtr=1,NtStatus=0),
            event(5,'FileIO/Write',IrpPtr=1,FileName='C:\\b'),
            event(6,'FileIO/OperationEnd',IrpPtr=1,NtStatus=0xC0000022)]
        output,_ = convert(rows)
        self.assertEqual([e['success'] for e in output],[True,False])
    def test_pending_collision_is_unknown(self):
        rows = identity()+[event(3,'FileIO/Write',IrpPtr=1,FileName='C:\\a'),
            event(4,'FileIO/Write',IrpPtr=1,FileName='C:\\b'),
            event(5,'FileIO/OperationEnd',IrpPtr=1,NtStatus=0)]
        output,_ = convert(rows)
        self.assertEqual([e['success'] for e in output],[None,None])
    def test_pid_reuse_requires_new_image(self):
        rows = identity()+[event(3,'Process/Stop'),event(4,'Process/Start',ImageFileName='other.exe'),
            event(5,'FileIO/Write',IrpPtr=1,FileName='C:\\a'),
            event(6,'FileIO/OperationEnd',IrpPtr=1,NtStatus=0)]
        self.assertEqual(convert(rows)[0],[])
    def test_preexisting_process_is_unresolved(self):
        self.assertEqual(convert([event(1,'FileIO/Write',IrpPtr=1,FileName='C:\\a')])[0],[])
    def test_rename_requires_matching_object(self):
        rows = identity()+[event(3,'FileIO/Rename',IrpPtr=1,FileObject=2,FileName='C:\\a'),
            event(4,'FileIO/RenamePath',IrpPtr=1,FileObject=9,FileName='C:\\b'),
            event(5,'FileIO/OperationEnd',IrpPtr=1,NtStatus=0)]
        self.assertEqual(convert(rows)[0],[])

class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = dict(schema_version=1, source='OpenProcess_same_handle', processes=[
            dict(pid=7, process_start_utc='2025-12-31T23:00:00Z', image_path='C:\\old.exe', qpc_before=2, qpc_after=3)])
        self.rows = [event(1,'Thread/Start'),
                     event(4,'FileIO/Write',IrpPtr=1,FileName='C:\\a'),
                     event(5,'FileIO/OperationEnd',IrpPtr=1,NtStatus=0), event(8,'Process/Stop')]
    def test_preexisting_process_resolves_after_observation(self):
        output,stats = convert(self.rows,self.snapshot)
        self.assertEqual(len(output),1)
        self.assertEqual(output[0]['image_path'],'c:\\old.exe')
        self.assertEqual(output[0]['process_start_utc'],'2025-12-31T23:00:00Z')
        self.assertEqual(stats['snapshot_rows_accepted'],1)
    def test_snapshot_does_not_apply_backwards(self):
        self.rows[1]['qpc']=2
        self.assertEqual(convert(self.rows,self.snapshot)[0],[])
    def test_exit_during_snapshot_rejected(self):
        self.rows.append(event(3,'Process/Stop'))
        self.assertEqual(convert(self.rows,self.snapshot)[0],[])
    def test_pid_reuse_does_not_inherit_path(self):
        self.rows += [event(9,'Process/Start',ImageFileName='new.exe'),
                      event(10,'FileIO/Write',IrpPtr=1,FileName='C:\\b'),
                      event(11,'FileIO/OperationEnd',IrpPtr=1,NtStatus=0)]
        output,_ = convert(self.rows,self.snapshot)
        self.assertEqual(len(output),1)
    def test_foreign_snapshot_interval_rejected(self):
        self.snapshot['processes'][0]['qpc_after']=100
        self.assertEqual(convert(self.rows,self.snapshot)[0],[])
    def test_duplicate_pid_rejected(self):
        self.snapshot['processes'] *= 2
        self.assertEqual(convert(self.rows,self.snapshot)[0],[])
    def test_multiple_observations_keep_original_trace_bounds(self):
        self.snapshot['processes'].append(dict(self.snapshot['processes'][0],pid=8,qpc_before=4,qpc_after=5))
        self.rows += [event(6,'FileIO/Write',pid=8,IrpPtr=2,FileName='C:\\b'),
                      event(7,'FileIO/OperationEnd',pid=8,IrpPtr=2,NtStatus=0)]
        output,stats=convert(self.rows,self.snapshot)
        self.assertEqual(stats['snapshot_rows_accepted'],2)
        self.assertEqual({e['pid'] for e in output},{7,8})

class ConfirmedCreationTests(unittest.TestCase):
    def records(self, status=0, info=2, options=0):
        return identity()+[event(3,'FileIO/Create',IrpPtr=1,FileName='C:\\new',CreateOptions=options),
                           event(4,'FileIO/OperationEnd',IrpPtr=1,NtStatus=status,ExtraInfo=info)]
    def test_created_not_opened(self):
        self.assertEqual(convert(self.records())[0][0]['action'],'create')
        self.assertEqual(convert(self.records(info=1))[0],[])
    def test_failed_or_pending_create_not_created(self):
        self.assertEqual(convert(self.records(status=0xC0000043))[0],[])
        self.assertEqual(convert(self.records(status=0x103))[0],[])
    def test_directory_not_emitted_as_file(self):
        self.assertEqual(convert(self.records(options=1))[0],[])
