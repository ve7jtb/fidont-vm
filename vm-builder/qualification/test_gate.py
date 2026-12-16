import unittest
from gate import require_clean, verify_reboot
from uuid import uuid4


class ReleaseTests(unittest.TestCase):
    def test_release_inputs(self):
        vm, ref = "a"*40, "b"*40
        clean = dict(fidont_commit=vm, reference=ref, source_dirty=False, reference_dirty=False)
        require_clean(clean,vm,ref)
        for change in [dict(source_dirty=True),dict(reference_dirty=True),
                       dict(reference=vm),dict(fidont_commit=ref)]:
            with self.assertRaises(ValueError):
                require_clean(clean|change,vm,ref)

    def test_guest_reboot(self):
        registrations = [dict(alg=alg,id=f"{i:02x}",user=f"{i:02x}",key="ab",
                         domain="other.fidont.test" if i==2 else "boot.fidont.test")
                         for i,alg in enumerate((-7,-59,-60))]
        before = dict(boot=str(uuid4()),records=registrations)
        after = dict(before,boot=str(uuid4()))
        verify_reboot(before,after)
        for bad in [before, dict(after,records=registrations[:-1]),dict(after,boot="invalid")]:
            with self.assertRaises(ValueError):
                verify_reboot(before,bad)
