import json
from pathlib import Path
import subprocess
import sys

import pytest

from bmcyber.interface.Applications import load
from bmcyber.managed import preview

FIXTURE = Path(__file__).parent / 'managed/bmsandbox.jsonl'
REGISTER = json.loads(FIXTURE.read_text().splitlines()[0])


def test_preview_is_disabled_v2(tmp_path):
    result = preview(REGISTER)
    declaration = result['candidate']
    directory = tmp_path / 'applications'
    directory.mkdir()
    (directory / 'managed-bmsandbox-dev.json').write_text(json.dumps(declaration))
    assert load(tmp_path).routes == ()
    assert declaration['load_balancing'] == dict(REGISTER['route'], enabled=False, public=False)
    assert result['dry_run'] and result['desired_revision'] is None
    assert set(result['gateways']) == {'paris', 'kermit', 'islands'}
    assert all(set(row.values()) == {None} for row in result['gateways'].values())


@pytest.mark.parametrize('override', [
    {'version': True}, {'expected_revision': -1}, {'expected_revision': False},
    {'owner': '../'}, {'resource_id': 'A'}, {'operation': 'deploy'}, {'key': 'secret'},
    *[{'route': dict(REGISTER['route'], **extra)} for extra in (
        {'public': True}, {'enabled': True}, {'node_port': 443}, {'hostname': 'bad name'})],
])
def test_bad_envelope(override):
    with pytest.raises(ValueError):
        preview(dict(REGISTER, **override))


def test_json_lines():
    text = FIXTURE.read_text() + '{"owner":"secret","owner":"duplicate"}\n'
    proc = subprocess.run([sys.executable, '-m', 'bmcyber.managed', 'preview'],
                          input=text, capture_output=True, text=True, timeout=5)
    assert proc.returncode == 1 and not proc.stderr and 'secret' not in proc.stdout
    results = list(map(json.loads, proc.stdout.splitlines()))
    assert [r['operation'] for r in results[:-1]] == ['register', 'activate', 'inspect']
    assert results[-1]['error'] == 'invalid_request'
