"""MTP wire format: containers, ObjectInfo datasets, strings, arrays.

Pure standard library. Byte layout is pinned to what a uMTP-Responder style
device parses, so a host built on this module talks to the real pen:

    ObjectInfo dataset (SendObjectInfo / GetObjectInfo data phase)
      0x00 storage id      (I)
      0x04 object format   (H)
      0x06 protection      (H)
      0x08 object size     (I)
      0x0C thumb format    (H)
      0x0E thumb size      (I)
      0x12 thumb width     (I)
      0x16 thumb height    (I)
      0x1A image width     (I)
      0x1E image height    (I)
      0x22 image bit depth (I)
      0x26 parent object   (I)
      0x2A association type(H)
      0x2C association desc(I)
      0x30 sequence number (I)
      0x34 file name       (string: 1 byte char count incl. NUL, UTF-16LE, NUL)
      ...   date created / date modified (strings), keywords (1 byte)

The device reads the file name from offset 0x34 and builds the on-disk path as
"<parent folder>/<file name>" without any sanitising (see RESEARCH.md).
"""
import struct

# container types
COMMAND, DATA, RESPONSE, EVENT = 1, 2, 3, 4
HEADER = struct.Struct('<IHHI')          # length, type, code, transaction id
HEADER_SIZE = HEADER.size               # 12

# operations
OP_GET_DEVICE_INFO = 0x1001
OP_OPEN_SESSION = 0x1002
OP_CLOSE_SESSION = 0x1003
OP_GET_STORAGE_IDS = 0x1004
OP_GET_STORAGE_INFO = 0x1005
OP_GET_OBJECT_HANDLES = 0x1007
OP_GET_OBJECT_INFO = 0x1008
OP_GET_OBJECT = 0x1009
OP_DELETE_OBJECT = 0x100B
OP_SEND_OBJECT_INFO = 0x100C
OP_SEND_OBJECT = 0x100D
OP_GET_PARTIAL_OBJECT = 0x101B
OP_SET_OBJECT_PROP_VALUE = 0x9804
OP_GET_PARTIAL_OBJECT_64 = 0x95C1
OP_SEND_PARTIAL_OBJECT = 0x95C2
OP_TRUNCATE_OBJECT = 0x95C3

# responses
R_OK = 0x2001
R_GENERAL_ERROR = 0x2002
R_SESSION_NOT_OPEN = 0x2003
R_OPERATION_NOT_SUPPORTED = 0x2005
R_INCOMPLETE_TRANSFER = 0x2007
R_INVALID_STORAGE_ID = 0x2008
R_INVALID_OBJECT_HANDLE = 0x2009
R_STORE_READ_ONLY = 0x200E
R_ACCESS_DENIED = 0x200F
R_OBJECT_WRITE_PROTECTED = 0x200D
R_PARTIAL_DELETION = 0x2012
R_INVALID_PARAMETER = 0x201D

RESPONSE_NAMES = {
    R_OK: 'OK', R_GENERAL_ERROR: 'GENERAL_ERROR', R_SESSION_NOT_OPEN: 'SESSION_NOT_OPEN',
    R_OPERATION_NOT_SUPPORTED: 'OPERATION_NOT_SUPPORTED', R_INCOMPLETE_TRANSFER: 'INCOMPLETE_TRANSFER',
    R_INVALID_STORAGE_ID: 'INVALID_STORAGE_ID', R_INVALID_OBJECT_HANDLE: 'INVALID_OBJECT_HANDLE',
    R_STORE_READ_ONLY: 'STORE_READ_ONLY', R_ACCESS_DENIED: 'ACCESS_DENIED',
    R_OBJECT_WRITE_PROTECTED: 'OBJECT_WRITE_PROTECTED', R_PARTIAL_DELETION: 'PARTIAL_DELETION',
    R_INVALID_PARAMETER: 'INVALID_PARAMETER',
}

# object formats / properties
FORMAT_UNDEFINED = 0x3000
FORMAT_ASSOCIATION = 0x3001
PROP_OBJECT_FILE_NAME = 0xDC07

ROOT = 0xFFFFFFFF          # "the storage root" as a parent handle
ALL_FORMATS = 0xFFFFFFFF

MAX_NAME_CHARS = 255       # the name length is a single byte on the wire


class MtpError(Exception):
    def __init__(self, code, op=None):
        self.code = code
        self.op = op
        name = RESPONSE_NAMES.get(code, '0x%04X' % code)
        super().__init__('MTP response %s (0x%04X)%s' % (name, code, '' if op is None else ' on op 0x%04X' % op))


def container(kind, code, txid, payload=b'', params=()):
    """Build a full MTP container."""
    params = tuple(params)
    body = struct.pack('<%dI' % len(params), *params) if params else b''
    total = HEADER_SIZE + len(body) + len(payload)
    return HEADER.pack(total, kind, code, txid) + body + payload


def parse_container(blob):
    """Return (kind, code, txid, params, payload) for one container."""
    if len(blob) < HEADER_SIZE:
        raise ValueError('short container: %d bytes' % len(blob))
    length, kind, code, txid = HEADER.unpack_from(blob, 0)
    if length != len(blob):
        raise ValueError('container length mismatch: header %d, got %d' % (length, len(blob)))
    rest = blob[HEADER_SIZE:]
    if kind in (DATA, EVENT):
        # data and event containers carry no parameters: everything after the header is payload
        return kind, code, txid, (), rest
    count = len(rest) // 4
    params = struct.unpack_from('<%dI' % count, rest, 0) if count else ()
    return kind, code, txid, params, rest[count * 4:]


def mtp_string(text):
    """MTP string: 1 byte char count (NUL included) + UTF-16LE + NUL."""
    if text is None:
        text = ''
    raw = text.encode('utf-16-le')
    chars = len(raw) // 2 + 1
    if chars > MAX_NAME_CHARS:
        raise ValueError('MTP string too long: %d chars (max %d)' % (chars, MAX_NAME_CHARS))
    return bytes([chars]) + raw + b'\0\0'


def parse_string(data, offset):
    """Return (text, next offset)."""
    if offset >= len(data):
        return '', offset
    chars = data[offset]
    end = offset + 1 + chars * 2
    raw = data[offset + 1:min(end, len(data))]
    return raw.decode('utf-16-le', errors='replace').split('\0')[0], end


def parse_array(data, offset=0, fmt='I'):
    count = struct.unpack_from('<I', data, offset)[0]
    size = struct.calcsize(fmt)
    values = list(struct.unpack_from('<%d%s' % (count, fmt), data, offset + 4))
    return values, offset + 4 + count * size


OBJECT_INFO_FIXED = struct.Struct('<IHHIHIIIIIIIHII')
assert OBJECT_INFO_FIXED.size == 52


def object_info_dataset(storage, name, size=0, parent=0, folder=False):
    """ObjectInfo dataset as sent in the SendObjectInfo data phase."""
    fixed = OBJECT_INFO_FIXED.pack(
        storage,
        FORMAT_ASSOCIATION if folder else FORMAT_UNDEFINED,
        0,                                  # protection status
        size,
        0,                                  # thumb format
        0, 0, 0,                            # thumb size / width / height
        0, 0, 0,                            # image width / height / bit depth
        parent,
        1 if folder else 0,                 # association type (generic folder)
        0,                                  # association description
        0,                                  # sequence number
    )
    return fixed + mtp_string(name) + mtp_string('19700101T000000') + mtp_string('19700101T000000') + b'\0'


def parse_object_info(data):
    """Decode an ObjectInfo dataset into a dict."""
    if len(data) < OBJECT_INFO_FIXED.size:
        raise ValueError('ObjectInfo dataset too short: %d bytes' % len(data))
    fields = OBJECT_INFO_FIXED.unpack_from(data, 0)
    name, offset = parse_string(data, OBJECT_INFO_FIXED.size)
    created, offset = parse_string(data, offset)
    modified, _ = parse_string(data, offset)
    return {
        'storage': fields[0], 'format': fields[1], 'protection': fields[2], 'size': fields[3],
        'parent': fields[11], 'association_type': fields[12], 'name': name,
        'created': created, 'modified': modified,
        'is_folder': fields[1] == FORMAT_ASSOCIATION,
    }


def device_info_fields(data):
    """Decode the GetDeviceInfo dataset (only the parts we care about)."""
    off = 0
    standard_version, vendor_ext, mtp_version = struct.unpack_from('<HIH', data, off)
    off += 8
    extensions, off = parse_string(data, off)
    functional_mode = struct.unpack_from('<H', data, off)[0]
    off += 2
    operations, off = parse_array(data, off, 'H')
    events, off = parse_array(data, off, 'H')
    device_props, off = parse_array(data, off, 'H')
    capture_formats, off = parse_array(data, off, 'H')
    playback_formats, off = parse_array(data, off, 'H')
    manufacturer, off = parse_string(data, off)
    model, off = parse_string(data, off)
    version, off = parse_string(data, off)
    serial, off = parse_string(data, off)
    return {
        'standard_version': standard_version, 'mtp_version': mtp_version, 'extensions': extensions,
        'operations': operations, 'events': events, 'device_properties': device_props,
        'playback_formats': playback_formats, 'manufacturer': manufacturer, 'model': model,
        'device_version': version, 'serial': serial,
    }
