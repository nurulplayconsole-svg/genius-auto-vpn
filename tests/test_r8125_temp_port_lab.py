"""Isolated dynamic config and both RouterOS plans; kernel runs on source VPS."""
import tempfile,unittest,os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import r8125_temp_port_lab as lab
class TemporaryPort(unittest.TestCase):
    def test_fixture_append_duplicate_and_exact_config_restore(self):
        cfg=lab.cfg;real=cfg.PATH
        planner=lab.load('temporary_intent_test',Path(__file__).resolve().parents[1]/'payload/opt/genius-fast77/r8125_router_intent.py')
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'ports.json'
            with patch.object(cfg,'PATH',path),patch.object(cfg,'pwd',SimpleNamespace(getpwnam=lambda _:SimpleNamespace(pw_uid=os.geteuid()))):
                for ver in (6,7):self.assertTrue(lab.plan_proof(planner,ver,()))
                self.assertEqual(cfg.append(str(lab.TEST)),((lab.TEST,),()))
                self.assertEqual(cfg.append(str(lab.TEST)),((),(lab.TEST,)))
                for ver in (6,7):self.assertTrue(lab.plan_proof(planner,ver,(lab.TEST,)))
                path.unlink()
                self.assertEqual(cfg.current_ports(),cfg.PORTS)
                for ver in (6,7):self.assertTrue(lab.plan_proof(planner,ver,()))
        self.assertEqual(cfg.PATH,real)
if __name__=='__main__':unittest.main()
