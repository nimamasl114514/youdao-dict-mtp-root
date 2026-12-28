import struct

import pytest

import mtpproto as P


def test_container_roundtrip():
    blob = P.container(P.COMMAND, P.OP_SEND_OBJECT_INFO, 7, b'abc', (1, 2, 3))
    kind, code, txid, params, payload = P.parse_container(blob)
    assert (kind, code, txid, params, payload) == (P.COMMAND, P.OP_SEND_OBJECT_INFO, 7, (1, 2, 3), b'abc')


def test_container_length_is_checked():
    blob = P.container(P.COMMAND, P.OP_GET_OBJECT, 1)
    with pytest.raises(ValueError):
        P.parse_container(blob + b'\0')


def test_string_length_byte_counts_the_nul():
    raw = P.mtp_string('ab')
    assert raw[0] == 3                      # 2 chars + terminator
    assert raw[1:] == 'ab\0'.encode('utf-16-le')
    assert P.parse_string(raw, 0) == ('ab', len(raw))


def test_string_rejects_overlong_names():
    with pytest.raises(ValueError):
        P.mtp_string('x' * 300)


def test_object_info_field_offsets_match_the_device_parser():
    data = P.object_info_dataset(0x00010001, '../../tmp/x', 1234, 0, folder=False)
    assert struct.unpack_from('<I', data, 0x00)[0] == 0x00010001     # storage id
    assert struct.unpack_from('<H', data, 0x04)[0] == P.FORMAT_UNDEFINED
    assert struct.unpack_from('<I', data, 0x08)[0] == 1234           # object size
    assert struct.unpack_from('<H', data, 0x2A)[0] == 0              # association type
    assert data[0x34] == len('../../tmp/x') + 1                      # file name length byte
    assert P.parse_object_info(data)['name'] == '../../tmp/x'


def test_folder_dataset_uses_association_format():
    data = P.object_info_dataset(1, 'dir', 0, 0, folder=True)
    assert struct.unpack_from('<H', data, 0x04)[0] == P.FORMAT_ASSOCIATION
    assert struct.unpack_from('<H', data, 0x2A)[0] == 1
    assert P.parse_object_info(data)['is_folder'] is True


def test_device_info_decoding():
    ops = (0x1001, 0x100C)
    body = struct.pack('<HIH', 100, 6, 100) + P.mtp_string('ext') + struct.pack('<H', 0)
    body += struct.pack('<I', len(ops)) + struct.pack('<%dH' % len(ops), *ops)
    body += struct.pack('<I', 0) * 4          # events, device props, capture formats, playback formats
    body += P.mtp_string('Maker') + P.mtp_string('Model') + P.mtp_string('1.0') + P.mtp_string('SN123')
    fields = P.device_info_fields(body)
    assert fields['operations'] == list(ops)
    assert (fields['manufacturer'], fields['model'], fields['serial']) == ('Maker', 'Model', 'SN123')
