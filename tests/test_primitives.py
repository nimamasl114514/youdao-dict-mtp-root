import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import mtpproto as P
from fake_responder import build_sandbox
from mtpclient import MtpClient
from primitives import Refused, RootFs
from transport import LoopbackTransport


@pytest.fixture
def device(tmp_path):
    responder = build_sandbox(str(tmp_path / 'dev'))
    client = MtpClient(LoopbackTransport(responder)).open()
    fs = RootFs(client, journal=str(tmp_path / 'journal.jsonl'))
    yield fs, responder, str(tmp_path / 'dev')
    client.close()


@pytest.fixture
def patched_device(tmp_path):
    responder = build_sandbox(str(tmp_path / 'dev'), sanitize=True)
    client = MtpClient(LoopbackTransport(responder)).open()
    fs = RootFs(client)
    yield fs, responder
    client.close()


def host(root, vpath):
    return os.path.join(root, vpath.lstrip('/').replace('/', os.sep))


def test_session_and_listing(device):
    fs, _, root = device
    info = fs.c.device_info()
    assert info['model'] == 'FakeResponder'
    assert P.OP_SEND_OBJECT_INFO in info['operations']
    names = {item['path'] for item in fs.tree()}
    assert '/Music' in names and '/Music/readme.txt' in names


def test_traversal_write_creates_the_marker(device):
    fs, _, root = device
    fs.write('/tmp/.adb_auth_verified', b'')
    assert os.path.isfile(host(root, '/tmp/.adb_auth_verified'))
    assert os.path.getsize(host(root, '/tmp/.adb_auth_verified')) == 0


def test_traversal_write_carries_content_and_is_0600(device):
    fs, _, root = device
    payload = b'#!/bin/sh\necho hi\n'
    fs.write('/tmp/hook.sh', payload)
    path = host(root, '/tmp/hook.sh')
    assert open(path, 'rb').read() == payload
    if os.name != 'nt':
        assert oct(os.stat(path).st_mode & 0o777) == '0o600'     # the responder's fixed mode


def test_write_refuses_to_truncate_without_force(device):
    fs, _, root = device
    victim = host(root, '/etc/init.d/S99_run_test_scripts')
    before = open(victim, 'rb').read()
    with pytest.raises(Refused):
        fs.write('/etc/init.d/S99_run_test_scripts', b'pwned')
    assert open(victim, 'rb').read() == before
    fs.write('/etc/init.d/S99_run_test_scripts', b'pwned', force=True)
    assert open(victim, 'rb').read() == b'pwned'


def test_write_verifies_the_size(device):
    fs, _, _ = device
    handle = fs.write('/tmp/sized.bin', b'x' * 4096)
    assert fs.stat(handle)['size'] == 4096


def test_write_detects_a_short_write(tmp_path):
    responder = build_sandbox(str(tmp_path / 'dev'))
    responder.fault = 'short_write'
    client = MtpClient(LoopbackTransport(responder)).open()
    try:
        fs = RootFs(client)
        with pytest.raises(Refused):
            fs.write('/tmp/short.bin', b'12345')
    finally:
        client.close()


def test_oracle_reports_existing_and_missing_paths(device):
    fs, _, root = device
    assert fs.exists('/etc/init.d/S99_run_test_scripts') is True
    assert fs.exists('/etc/init.d/does-not-exist') is False
    assert not os.path.exists(host(root, '/etc/init.d/does-not-exist'))     # probe cleaned up


def test_oracle_leaves_no_probe_directories_behind(device):
    fs, _, root = device
    for _ in range(5):
        fs.exists('/tmp/whatever')
    assert sorted(os.listdir(host(root, '/tmp'))) == []


def test_oracle_is_unknown_when_the_parent_is_not_writable(device):
    if os.name == 'nt':
        pytest.skip('chmod does not restrict directories on Windows')
    fs, _, root = device
    locked = host(root, '/usr/bin')
    os.chmod(locked, 0o500)
    try:
        assert fs.exists('/usr/bin/ota_mgr') is None
    finally:
        os.chmod(locked, 0o700)


def test_resolve_walks_down_to_the_first_missing_component(device):
    fs, _, _ = device
    assert fs.resolve('/etc/init.d/nope/deeper') == {
        'exists': False, 'first_missing': '/etc/init.d/nope', 'deepest_existing': '/etc/init.d'}
    assert fs.resolve('/etc/init.d')['exists'] is True


def test_delete_removes_a_file_outside_the_storage(device):
    fs, _, root = device
    target = host(root, '/tmp/victim')
    open(target, 'wb').write(b'precious')
    fs.delete('/tmp/victim')
    assert not os.path.exists(target)


def test_delete_refuses_directories(device):
    fs, _, _ = device
    with pytest.raises(Refused):
        fs.delete('/etc/init.d')


def test_delete_refuses_missing_paths(device):
    fs, _, _ = device
    with pytest.raises(Refused):
        fs.delete('/tmp/not-here')


def test_move_relocates_an_in_storage_file(device):
    fs, _, root = device
    handle = fs.c.upload(fs.storage, P.ROOT, 'payload', b'#!/bin/sh\n')
    fs.move(handle, '/tmp/installed.sh')
    assert open(host(root, '/tmp/installed.sh'), 'rb').read() == b'#!/bin/sh\n'
    assert not os.path.exists(host(root, '/userdata/payload'))


def test_dangerous_targets_are_refused(device):
    fs, _, _ = device
    with pytest.raises(Refused):
        fs.write('/dev/block/mmcblk0p1', b'\0')
    with pytest.raises(Refused):
        fs.delete('/proc/self/mem')


def test_journal_records_every_mutation(device, tmp_path):
    fs, _, _ = device
    fs.write('/tmp/a', b'1')
    fs.mkdir('/tmp/dir')
    fs.delete('/tmp/a')
    lines = open(str(tmp_path / 'journal.jsonl'), encoding='utf-8').read().strip().splitlines()
    assert [__import__('json').loads(line)['op'] for line in lines] == ['write', 'mkdir', 'delete']


def test_read_channel_is_limited_to_the_storage(device):
    fs, _, root = device
    open(host(root, '/tmp/secret'), 'w').write('nope')
    assert fs.find_hook_candidates() == []            # nothing in the exported storage matches


def test_hook_candidates_are_found_inside_the_storage(device):
    fs, _, root = device
    os.makedirs(host(root, '/userdata/test_scripts'), exist_ok=True)
    with open(host(root, '/userdata/test_scripts/10-boot.sh'), 'w') as fh:
        fh.write('#!/bin/sh\n# called by /etc/init.d/S99_run_test_scripts\n')
    hits = fs.find_hook_candidates()
    assert hits and hits[0]['path'] == '/test_scripts/10-boot.sh'


def test_patched_responder_blocks_the_traversal(patched_device):
    fs, _ = patched_device
    assert fs.selfcheck()['traversal'] is False
    with pytest.raises(P.MtpError) as excinfo:
        fs.write('/tmp/.adb_auth_verified', b'')
    assert excinfo.value.code == P.R_ACCESS_DENIED


def test_vulnerable_responder_passes_the_selfcheck(device):
    fs, _, _ = device
    check = fs.selfcheck()
    assert check['in_storage'] is True and check['traversal'] is True
