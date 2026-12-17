import unittest
import subprocess
from pathlib import Path


class Diagnostics(unittest.TestCase):
    def test_scope(self):
        error = "End Point Request ERROR: -108\n"
        for phase, ok in [("active",False),("teardown",True)]:
            result = subprocess.run(["awk","-v","id=test","-f",Path(__file__).with_name("usb-events.awk")],
                input=error+"test start\ntest "+phase+"\n"+error+"test end\n"+error,
                text=True,capture_output=True)
            self.assertEqual(result.returncode==0, ok)
            self.assertIn("unexpected="+str(int(not ok)), result.stdout)

    def test_long_session_requires_both_markers(self):
        lines = "test active\n" * 50000
        for start, end, ok in [("test start\n","test end\n",True),
                               ("","test end\n",False), ("test start\n","",False)]:
            result = subprocess.run(["awk","-v","id=test","-f",Path(__file__).with_name("usb-events.awk")],
                input=start+lines+end,text=True,capture_output=True)
            self.assertEqual(result.returncode == 0, ok)

    def test_readiness(self):
        subprocess.run(["node","-e","""
        const ready=require('./preflight.cjs'), assert=require('assert/strict');
        (async()=>{
            let n=0;
            assert.equal(await ready(async()=>{if(!n++)throw {actual:503};return 4},2),4);
            await assert.rejects(ready(async()=>{throw Error('mismatch')},2));
        })().catch(()=>process.exit(1));
        """], cwd=Path(__file__).parent,check=True)
