"""Behavioral checks for install.sh's config-value escaping."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / 'm1nervac0nsole/install.sh'


class InstallScriptTests(unittest.TestCase):
    def test_script_parses(self):
        subprocess.run(['bash', '-n', str(SCRIPT)], check=True)

    def test_env_writer_round_trips_awkward_passwords(self):
        password = 'p&|w\\d$x'
        with tempfile.TemporaryDirectory() as tmp:
            env = Path(tmp) / '.env'
            env.write_text('POSTGRES_PASSWORD=old\nANTHROPIC_API_KEY=keep\n')
            subprocess.run(
                ['bash', '-c', 'source "$1"; set_env_value "$2" POSTGRES_PASSWORD "$3"',
                 'bash', str(SCRIPT), str(env), password],
                capture_output=True, text=True, check=True)
            self.assertEqual(env.read_text(),
                             f'POSTGRES_PASSWORD={password}\nANTHROPIC_API_KEY=keep\n')

    def test_json_escape_keeps_the_config_parseable(self):
        value = 'p"a\\s&|'
        escaped = subprocess.run(
            ['bash', '-c', 'source "$1"; json_escape "$2"', 'bash', str(SCRIPT), value],
            capture_output=True, text=True, check=True).stdout
        document = '{"password": "' + escaped + '"}'
        self.assertEqual(json.loads(document)['password'], value)

    def test_port_validation_accepts_only_tcp_ports(self):
        source = ('source "$1"; for p in "${@:2}"; do '
                  'if valid_port "$p"; then echo "$p ok"; else echo "$p bad"; fi; done')
        out = subprocess.run(
            ['bash', '-c', source, 'bash', str(SCRIPT), '5432', '1', '65535', '0', '65536', 'abc', '12x'],
            capture_output=True, text=True, check=True).stdout
        self.assertEqual(out.splitlines(),
                         ['5432 ok', '1 ok', '65535 ok', '0 bad', '65536 bad', 'abc bad', '12x bad'])

    def test_sourcing_does_not_run_the_installer(self):
        out = subprocess.run(['bash', '-c', 'source "$1"; echo sourced', 'bash', str(SCRIPT)],
                            capture_output=True, text=True, check=True).stdout
        self.assertEqual(out, 'sourced\n')


if __name__ == '__main__':
    unittest.main()
