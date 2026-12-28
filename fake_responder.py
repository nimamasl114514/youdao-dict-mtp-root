"""A faithful stand-in for the pen's MTP responder, for tests and self checks.

It reproduces the behaviour of uMTP-Responder 1.3.10 (the code the pen's daemon
is built on) for every operation we use:

  * SendObjectInfo builds "<parent folder>/<name>" with a plain string
    concatenation and no sanitising, then
        file   -> open(path, O_WRONLY|O_CREAT|O_TRUNC, 0600)
        folder -> mkdir(path, 0700)
    which is exactly the traversal the public unlock script relies on.
  * SetObjectPropValue(0xDC07) renames through the same concatenation.
  * DeleteObject removes the entry path (rmtree for folders).
  * GetObject / GetPartialObject / TruncateObject work on the entry path.
  * Errors map to the same MTP response codes (ACCESS_DENIED on any failed
    open/mkdir/rename, INVALID_OBJECT_HANDLE for unknown handles).

Deviations, all deliberate and documented:
  * paths are resolved lexically with POSIX semantics and clamped at the
    sandbox root, instead of being handed to the kernel - this keeps the tests
    from ever touching the host filesystem while behaving identically for
    symlink-free paths;
  * an entry with the same parent+name is replaced instead of duplicated, so
    repeated probes stay deterministic.

`sanitize=True` models a patched responder: any name containing ".." or "/"
is refused with ACCESS_DENIED.
"""
import os
import shutil
import stat
import struct

import mtpproto as P

STORAGE_ID = 0x00010001
SUPPORTED_OPS = (
    P.OP_GET_DEVICE_INFO, P.OP_OPEN_SESSION, P.OP_CLOSE_SESSION, P.OP_GET_STORAGE_IDS,
    P.OP_GET_STORAGE_INFO, P.OP_GET_OBJECT_HANDLES, P.OP_GET_OBJECT_INFO, P.OP_GET_OBJECT,
    P.OP_DELETE_OBJECT, P.OP_SEND_OBJECT_INFO, P.OP_SEND_OBJECT, P.OP_GET_PARTIAL_OBJECT,
    P.OP_SET_OBJECT_PROP_VALUE, P.OP_GET_PARTIAL_OBJECT_64, P.OP_SEND_PARTIAL_OBJECT,
    P.OP_TRUNCATE_OBJECT,
)
SUPPORTED_EVENTS = (0x4002, 0x4003)


class Entry:
    __slots__ = ('handle', 'name', 'parent', 'vpath', 'is_dir')

    def __init__(self, handle, name, parent, vpath, is_dir):
        self.handle, self.name, self.parent, self.vpath, self.is_dir = handle, name, parent, vpath, is_dir


class FakeResponder:
    def __init__(self, root, storage_vpath='/userdata', sanitize=False, fault=None):
        self.root = os.path.abspath(root)
        self.fault = fault                      # 'short_write' drops the last byte of an upload
        self.storage_vpath = storage_vpath
        self.sanitize = sanitize
        self.entries = {0: Entry(0, '', 0xFFFFFFFF, storage_vpath, True)}
        self.next_handle = 1
        self.session_open = False
        self.pending = None
        self.log = []
        os.makedirs(self.host(storage_vpath), exist_ok=True)
        self._scan()

    # -- virtual filesystem ----------------------------------------------
    def host(self, vpath):
        return os.path.join(self.root, vpath.lstrip('/').replace('/', os.sep))

    @staticmethod
    def vjoin(parent, name):
        """POSIX join of a virtual path with an unsanitised name."""
        stack = [part for part in parent.split('/') if part]
        for part in name.split('/'):
            if part in ('', '.'):
                continue
            if part == '..':
                if stack:
                    stack.pop()
                continue
            stack.append(part)
        return '/' + '/'.join(stack)

    def _scan(self):
        base = self.host(self.storage_vpath)
        for dirpath, dirnames, filenames in os.walk(base):
            rel = os.path.relpath(dirpath, base).replace(os.sep, '/')
            parent_v = self.storage_vpath if rel == '.' else self.storage_vpath + '/' + rel
            parent_entry = self._entry_by_vpath(parent_v)
            for name in dirnames:
                self._add(name, parent_entry.handle, parent_v + '/' + name, True)
            for name in filenames:
                self._add(name, parent_entry.handle, parent_v + '/' + name, False)

    def _entry_by_vpath(self, vpath):
        for entry in self.entries.values():
            if entry.vpath == vpath:
                return entry
        return None

    def _sync(self):
        """Pick up files that appeared in the storage, like the daemon's inotify watch does."""
        known = {entry.vpath for entry in self.entries.values()}
        base = self.host(self.storage_vpath)
        for dirpath, dirnames, filenames in os.walk(base):
            rel = os.path.relpath(dirpath, base).replace(os.sep, '/')
            parent_v = self.storage_vpath if rel == '.' else self.storage_vpath + '/' + rel
            parent_entry = self._entry_by_vpath(parent_v) or self.entries[0]
            for name in dirnames:
                vpath = parent_v + '/' + name
                if vpath not in known:
                    self._add(name, parent_entry.handle, vpath, True)
            for name in filenames:
                vpath = parent_v + '/' + name
                if vpath not in known:
                    self._add(name, parent_entry.handle, vpath, False)

    def _add(self, name, parent, vpath, is_dir):
        existing = [e for e in self.entries.values() if e.parent == parent and e.name == name]
        for entry in existing:
            del self.entries[entry.handle]
        entry = Entry(self.next_handle, name, parent, vpath, is_dir)
        self.entries[self.next_handle] = entry
        self.next_handle += 1
        return entry

    # -- protocol ---------------------------------------------------------
    def feed(self, blob):
        kind, code, txid, params, payload = P.parse_container(blob)
        if kind == P.COMMAND:
            self.pending = {'code': code, 'txid': txid, 'params': params, 'data': None}
            out = self._on_command(code, txid, params)
            if out is not None:
                return out
            return []
        if kind == P.DATA:
            if not self.pending:
                return [self._response(P.R_GENERAL_ERROR, txid)]
            self.pending['data'] = payload
            return self._on_data(self.pending)
        return [self._response(P.R_GENERAL_ERROR, txid)]

    def _response(self, code, txid, params=()):
        return P.container(P.RESPONSE, code, txid, b'', params)

    def _data(self, code, txid, payload):
        return P.container(P.DATA, code, txid, payload)

    def _on_command(self, code, txid, params):
        self.log.append(('command', hex(code), params))
        if code == P.OP_OPEN_SESSION:
            self.session_open = True
            return [self._response(P.R_OK, txid)]
        if code == P.OP_CLOSE_SESSION:
            self.session_open = False
            return [self._response(P.R_OK, txid)]
        if not self.session_open:
            return [self._response(P.R_SESSION_NOT_OPEN, txid)]
        if code == P.OP_GET_DEVICE_INFO:
            return [self._data(code, txid, self._device_info()), self._response(P.R_OK, txid)]
        if code == P.OP_GET_STORAGE_IDS:
            return [self._data(code, txid, struct.pack('<II', 1, STORAGE_ID)), self._response(P.R_OK, txid)]
        if code == P.OP_GET_OBJECT_HANDLES:
            storage, _fmt, parent = params
            if storage != STORAGE_ID:
                return [self._response(P.R_INVALID_STORAGE_ID, txid)]
            self._sync()
            parent_handle = 0 if parent in (P.ROOT, 0) else parent
            handles = [e.handle for e in self.entries.values() if e.parent == parent_handle]
            return [self._data(code, txid, struct.pack('<I', len(handles)) + struct.pack('<%dI' % len(handles), *handles)),
                    self._response(P.R_OK, txid)]
        if code == P.OP_GET_OBJECT_INFO:
            entry = self.entries.get(params[0])
            if entry is None:
                return [self._response(P.R_INVALID_OBJECT_HANDLE, txid)]
            return [self._data(code, txid, self._object_info(entry)), self._response(P.R_OK, txid)]
        if code in (P.OP_GET_OBJECT, P.OP_GET_PARTIAL_OBJECT, P.OP_GET_PARTIAL_OBJECT_64):
            entry = self.entries.get(params[0])
            if entry is None:
                return [self._response(P.R_INVALID_OBJECT_HANDLE, txid)]
            if code == P.OP_GET_OBJECT:
                offset, size = 0, None
            elif code == P.OP_GET_PARTIAL_OBJECT_64:
                offset, size = params[1] | (params[2] << 32), params[3]
            else:
                offset, size = params[1], params[2]
            try:
                with open(self.host(entry.vpath), 'rb') as fh:
                    fh.seek(offset)
                    blob = fh.read() if size is None else fh.read(size)
            except OSError:
                return [self._response(P.R_GENERAL_ERROR, txid)]
            extra = () if code == P.OP_GET_OBJECT else (len(blob),)
            return [self._data(code, txid, blob), self._response(P.R_OK, txid, extra)]
        if code == P.OP_DELETE_OBJECT:
            entry = self.entries.get(params[0])
            if entry is None:
                return [self._response(P.R_INVALID_OBJECT_HANDLE, txid)]
            path = self.host(entry.vpath)
            try:
                if entry.is_dir:
                    shutil.rmtree(path)
                else:
                    os.remove(path)
            except OSError:
                return [self._response(P.R_OBJECT_WRITE_PROTECTED, txid)]
            self._drop_tree(entry.handle)
            return [self._response(P.R_OK, txid)]
        if code == P.OP_TRUNCATE_OBJECT:
            entry = self.entries.get(params[0])
            if entry is None:
                return [self._response(P.R_INVALID_OBJECT_HANDLE, txid)]
            offset = params[1] | (params[2] << 32)
            try:
                os.truncate(self.host(entry.vpath), offset)
            except OSError:
                return [self._response(P.R_ACCESS_DENIED, txid)]
            return [self._response(P.R_OK, txid)]
        if code in (P.OP_SEND_OBJECT_INFO, P.OP_SEND_OBJECT, P.OP_SEND_PARTIAL_OBJECT, P.OP_SET_OBJECT_PROP_VALUE):
            return None                              # wait for the data phase
        return [self._response(P.R_OPERATION_NOT_SUPPORTED, txid)]

    def _on_data(self, pending):
        code, txid, params, data = pending['code'], pending['txid'], pending['params'], pending['data']
        self.pending = None
        if code == P.OP_SEND_OBJECT_INFO:
            return self._send_object_info(txid, params, data)
        if code == P.OP_SEND_OBJECT:
            entry = self.entries.get(self._last_created)
            if entry is None:
                return [self._response(P.R_INVALID_OBJECT_HANDLE, txid)]
            try:
                if self.fault == 'short_write':
                    data = data[:-1]
                with open(self.host(entry.vpath), 'r+b') as fh:
                    fh.seek(0)
                    fh.write(data)
                    fh.truncate()
            except OSError:
                return [self._response(P.R_ACCESS_DENIED, txid)]
            return [self._response(P.R_OK, txid)]
        if code == P.OP_SEND_PARTIAL_OBJECT:
            handle, offset, _size = params[0], params[1] | (params[2] << 32), params[3]
            entry = self.entries.get(handle)
            if entry is None:
                return [self._response(P.R_INVALID_OBJECT_HANDLE, txid)]
            try:
                with open(self.host(entry.vpath), 'r+b') as fh:
                    fh.seek(offset)
                    fh.write(data)
            except OSError:
                return [self._response(P.R_ACCESS_DENIED, txid)]
            return [self._response(P.R_OK, txid)]
        if code == P.OP_SET_OBJECT_PROP_VALUE:
            handle, prop = params[0], params[1]
            entry = self.entries.get(handle)
            if entry is None:
                return [self._response(P.R_INVALID_OBJECT_HANDLE, txid)]
            if prop != P.PROP_OBJECT_FILE_NAME:
                return [self._response(P.R_INVALID_PARAMETER, txid)]
            name, _ = P.parse_string(data, 0)
            if self.sanitize and ('..' in name or '/' in name):
                return [self._response(P.R_ACCESS_DENIED, txid)]
            parent = self.entries.get(entry.parent)
            parent_v = parent.vpath if parent else self.storage_vpath
            new_v = self.vjoin(parent_v, name)
            try:
                os.rename(self.host(entry.vpath), self.host(new_v))
            except OSError:
                return [self._response(P.R_GENERAL_ERROR, txid)]
            entry.name, entry.vpath = name, new_v
            return [self._response(P.R_OK, txid)]
        return [self._response(P.R_OPERATION_NOT_SUPPORTED, txid)]

    def _send_object_info(self, txid, params, data):
        storage, parent = params[0], params[1]
        if storage != STORAGE_ID:
            return [self._response(P.R_INVALID_STORAGE_ID, txid)]
        if len(data) < P.OBJECT_INFO_FIXED.size:
            return [self._response(P.R_GENERAL_ERROR, txid)]
        fmt = struct.unpack_from('<H', data, 0x04)[0]
        size = struct.unpack_from('<I', data, 0x08)[0]
        name, _ = P.parse_string(data, 0x34)
        parent_handle = 0 if parent in (P.ROOT, 0) else parent
        parent_entry = self.entries.get(parent_handle)
        if parent_entry is None or not parent_entry.is_dir:
            return [self._response(P.R_INVALID_OBJECT_HANDLE, txid)]
        if self.sanitize and ('..' in name or '/' in name):
            return [self._response(P.R_ACCESS_DENIED, txid)]
        vpath = self.vjoin(parent_entry.vpath, name)
        path = self.host(vpath)
        if fmt == P.FORMAT_ASSOCIATION:
            try:
                os.mkdir(path, 0o700)
            except OSError:
                return [self._response(P.R_ACCESS_DENIED, txid)]
            entry = self._add(name, parent_handle, vpath, True)
        else:
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            except OSError:
                return [self._response(P.R_ACCESS_DENIED, txid)]
            os.close(fd)
            entry = self._add(name, parent_handle, vpath, False)
        self._last_created = entry.handle
        return [self._response(P.R_OK, txid, (storage, parent, entry.handle))]

    def _drop_tree(self, handle):
        for child in [e.handle for e in self.entries.values() if e.parent == handle]:
            self._drop_tree(child)
        self.entries.pop(handle, None)

    # -- datasets ---------------------------------------------------------
    def _object_info(self, entry):
        path = self.host(entry.vpath)
        try:
            st = os.stat(path)
            size = st.st_size
            is_dir = stat.S_ISDIR(st.st_mode)
        except OSError:
            size, is_dir = 0, entry.is_dir
        return P.object_info_dataset(STORAGE_ID, entry.name, size, entry.parent, is_dir)

    def _device_info(self):
        out = struct.pack('<HIH', 100, 6, 100)
        out += P.mtp_string('microsoft.com: 1.0; android.com: 1.0;')
        out += struct.pack('<H', 0)
        out += struct.pack('<I', len(SUPPORTED_OPS)) + struct.pack('<%dH' % len(SUPPORTED_OPS), *SUPPORTED_OPS)
        out += struct.pack('<I', len(SUPPORTED_EVENTS)) + struct.pack('<%dH' % len(SUPPORTED_EVENTS), *SUPPORTED_EVENTS)
        out += struct.pack('<I', 0)          # device properties
        out += struct.pack('<I', 0)          # capture formats
        out += struct.pack('<I', 1) + struct.pack('<H', P.FORMAT_UNDEFINED)
        out += P.mtp_string('Fake') + P.mtp_string('FakeResponder') + P.mtp_string('1.0') + P.mtp_string('0000000000')
        return out

    _last_created = None


def build_sandbox(base, sanitize=False):
    """Create a device-like tree: /tmp, /etc/init.d, /usr/bin, /userdata/Music."""
    for path in ('tmp', 'etc/init.d', 'usr/bin', 'userdata/Music', 'userdata/Pictures', 'var/log'):
        os.makedirs(os.path.join(base, path.replace('/', os.sep)), exist_ok=True)
    with open(os.path.join(base, 'etc', 'init.d', 'S99_run_test_scripts'), 'w') as fh:
        fh.write('#!/bin/sh\n# stock hook: runs the factory scripts shipped in /userdata\n'
                 'for f in /userdata/test_scripts/*.sh; do [ -f "$f" ] && sh "$f"; done\nexit 0\n')
    with open(os.path.join(base, 'usr', 'bin', 'ota_mgr'), 'w') as fh:
        fh.write('#!/bin/sh\necho ota\n')
    with open(os.path.join(base, 'userdata', 'Music', 'readme.txt'), 'w') as fh:
        fh.write('hello\n')
    return FakeResponder(base, '/userdata', sanitize=sanitize)
