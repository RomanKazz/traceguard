import unittest
from traceguard.benign_suite import completed_operations
from test_etl import event

class CompletionAuditTests(unittest.TestCase):
    def test_reused_irp_does_not_reuse_old_failure(self):
        rows=[event(1,'FileIO/Create',IrpPtr=1),event(2,'FileIO/OperationEnd',IrpPtr=1,NtStatus=-1),
              event(3,'FileIO/Write',IrpPtr=1),event(4,'FileIO/OperationEnd',IrpPtr=1,NtStatus=0)]
        self.assertEqual([end['payload']['NtStatus'] for _,end in completed_operations(rows)],[-1,0])
    def test_collision_not_reported_as_proven_failure(self):
        rows=[event(1,'FileIO/Create',IrpPtr=1),event(2,'FileIO/Write',IrpPtr=1),
              event(3,'FileIO/OperationEnd',IrpPtr=1,NtStatus=-1)]
        self.assertEqual(list(completed_operations(rows)),[])
