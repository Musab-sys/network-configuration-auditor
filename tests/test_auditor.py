import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
from backend.auditor import audit
from backend.connector import fetch

SAMPLES = Path(__file__).resolve().parents[1] / 'configs' / 'samples'


class AuditorTests(unittest.TestCase):
    def test_secure(self):
        report = audit((SAMPLES / 'secure-router.cfg').read_text(), [])
        self.assertEqual([f['status'] for f in report['findings']], ['PASS'] * 6 + ['NA'] + ['PASS'] * 3)

    def test_insecure(self):
        report = audit((SAMPLES / 'insecure-switch.cfg').read_text(), ['GigabitEthernet0/2'])
        self.assertEqual([f['status'] for f in report['findings']], ['FAIL'] * 10)
        self.assertNotIn('public', str(report))

    def test_unknown_port_intent(self):
        report = audit((SAMPLES / 'insecure-switch.cfg').read_text())
        self.assertEqual(report['findings'][6]['status'], 'UNKNOWN')

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            audit('% Invalid input detected')

    def test_banner_body_is_not_global_config(self):
        report = audit('hostname R1\nbanner motd ^C\nip ssh version 2\n^C\nend')
        self.assertEqual(report['findings'][1]['status'], 'UNKNOWN')

    def test_connector_uses_read_only_show(self):
        module = MagicMock()
        session = module.ConnectHandler.return_value.__enter__.return_value
        session.check_enable_mode.return_value = True
        session.send_command.side_effect = ['hostname R1\nend', 'SSH Enabled - version 2.0']
        with patch.dict('sys.modules', {'netmiko': module}), patch.dict('os.environ', {'TEST_PASSWORD': 'fake'}):
            self.assertEqual(fetch({'host': '192.0.2.1', 'username': 'audit', 'password_env': 'TEST_PASSWORD'}), ('hostname R1\nend', 'SSH Enabled - version 2.0'))
        self.assertEqual(session.send_command.call_count, 2)
        session.send_command.assert_any_call('show running-config', read_timeout=60)
        session.send_command.assert_any_call('show ip ssh', read_timeout=20)
        session.send_config_set.assert_not_called()
        self.assertTrue(module.ConnectHandler.call_args.kwargs['ssh_strict'])


if __name__ == '__main__':
    unittest.main()

