"""Installer enrollment readiness uses panel permissions; no live mutation."""
import unittest
from unittest.mock import patch, call
import subprocess
import fresh_install as f

COUNTS={'v7_reservations':4,'v6_reserved':2}

class BrokerReadiness(unittest.TestCase):
    def test_panel_account_read_only_calls(self):
        with patch.object(f,'python_at',side_effect=[b'4\n',b'2\n']) as run:
            self.assertEqual(f.broker_count(7),4)
            self.assertEqual(f.broker_count(6),2)
            self.assertEqual(run.call_count,2)
            for c in run.call_args_list:
                self.assertEqual(c.args[0],'/opt/genius-auto-vpn-r5-admin')
                self.assertEqual(c.kwargs,{'service':True})
                self.assertIn('status' if c==run.call_args_list[0] else 'snapshot',c.args[1])
        for raw in (b'151\n',b'KEY=abc',b'-1',b'2\n3\n'):
            with patch.object(f,'python_at',return_value=raw), self.assertRaises(f.Review):
                f.broker_count(6)

    def test_ready_no_restart(self):
        with patch.object(f,'broker_count',side_effect=[4,2]) as probe, patch.object(f,'active',return_value=True), patch.object(f,'cmd') as cmd, patch.object(f,'say'):
            f.verify_enrollment_brokers(COUNTS,recover_v6=True)
            self.assertEqual(probe.call_args_list,[call(7),call(6)])
            cmd.assert_not_called()

    def test_single_v6_reload_and_recheck(self):
        with patch.object(f,'broker_count',side_effect=[4,f.Review('BROKER'),subprocess.TimeoutExpired('probe',30),2]) as probe, patch.object(f,'active',return_value=True), patch.object(f,'cmd') as cmd, patch.object(f.time,'sleep'), patch.object(f,'say'):
            f.verify_enrollment_brokers(COUNTS,attempts=2,recover_v6=True)
            self.assertEqual(probe.call_args_list,[call(7),call(6),call(6),call(6)])
            cmd.assert_called_once_with('systemctl','restart',f.V6_BROKER,timeout=40)

    def test_persistent_failure_stops(self):
        with patch.object(f,'broker_count',side_effect=[4,f.Review('BROKER'),f.Review('BROKER')]), patch.object(f,'active',return_value=True), patch.object(f,'cmd') as cmd, patch.object(f,'say'):
            with self.assertRaisesRegex(f.Review,'V6_ENROLLMENT_BROKER_UNAVAILABLE'):
                f.verify_enrollment_brokers(COUNTS,attempts=1,recover_v6=True)
            cmd.assert_called_once_with('systemctl','restart',f.V6_BROKER,timeout=40)

    def test_activation_readback_is_read_only(self):
        with patch.object(f,'broker_count',side_effect=[4,f.Review('BROKER')]), patch.object(f,'active',return_value=True), patch.object(f,'cmd') as cmd, patch.object(f,'say'):
            with self.assertRaisesRegex(f.Review,'V6_ENROLLMENT_BROKER_UNAVAILABLE'):
                f.verify_enrollment_brokers(COUNTS,attempts=1)
            cmd.assert_not_called()

    def test_count_mismatch_is_not_reconciled(self):
        with patch.object(f,'broker_count',side_effect=[4,1]), patch.object(f,'active',return_value=True), patch.object(f,'cmd') as cmd, patch.object(f,'say'):
            with self.assertRaisesRegex(f.Review,'V6_ENROLLMENT_BROKER_COUNT_MISMATCH'):
                f.verify_enrollment_brokers(COUNTS,recover_v6=True)
            cmd.assert_not_called()

    def test_v7_failure_does_not_restart_v6(self):
        with patch.object(f,'broker_count',side_effect=f.Review('BROKER')), patch.object(f,'cmd') as cmd:
            with self.assertRaisesRegex(f.Review,'V7_ENROLLMENT_BROKER_UNAVAILABLE'):
                f.verify_enrollment_brokers(COUNTS,attempts=1,recover_v6=True)
            cmd.assert_not_called()

if __name__=='__main__':unittest.main()
