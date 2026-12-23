import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


MODULE_PATH = Path(__file__).resolve().parents[1] / 'ssh-copy-id.py'
SPEC = importlib.util.spec_from_file_location('ssh_copy_id', MODULE_PATH)
ssh_copy_id_module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ssh_copy_id_module)


class FakeSSHClient:
    def __init__(self):
        self.connection = None

    def set_missing_host_key_policy(self, policy):
        pass

    def connect(self, **kwargs):
        self.connection = kwargs

    def close(self):
        pass


class SSHConfigUserTests(unittest.TestCase):
    def test_explicit_user_takes_precedence_over_ssh_config_user(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / 'config'
            config_path.write_text(
                'Host target\n'
                '    User root\n'
                '    HostName server.example\n',
                encoding='utf-8',
            )
            ssh_client = FakeSSHClient()

            with (
                patch.object(ssh_copy_id_module.paramiko, 'SSHClient', return_value=ssh_client),
                patch.object(ssh_copy_id_module.paramiko, 'AutoAddPolicy'),
                patch.object(
                    ssh_copy_id_module,
                    'resolve_keys_to_install',
                    return_value=([('ssh-ed25519', 'key-blob', '')], 'test key'),
                ),
            ):
                ssh_copy_id_module.ssh_copy_id(
                    user='ubuntu',
                    host='target',
                    config_file=str(config_path),
                    force=True,
                    dry_run=True,
                )

        self.assertEqual(ssh_client.connection['username'], 'ubuntu')
        self.assertEqual(ssh_client.connection['hostname'], 'server.example')


if __name__ == '__main__':
    unittest.main()
