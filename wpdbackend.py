"""Windows WPD backend: same primitives, no driver change, no libusb.

Windows claims the pen's MTP interface, so a raw USB client cannot talk to it
without replacing the driver. This backend goes through WPD instead and uses
the property pair the public unlock script proved on real hardware:

    WPD_OBJECT_NAME            (pid 4)  -> a harmless base name
    WPD_OBJECT_ORIGINAL_FILE_NAME (pid 12) -> the traversal path

The device builds the on-disk path from the second one.

STATUS: the create/write path is the one the public script already runs on a
real pen. Listing, folder creation, delete and read follow the documented WPD
API but have NOT been run against hardware here - treat them as unverified and
prefer the libusb backend (or adb) when you need them.
"""
import ctypes
import os
import sys
from pathlib import Path

import mtpproto as P

ROOT = P.ROOT


class NotSupported(Exception):
    pass


class _Pending:
    """Placeholder handle: WPD only returns the object id after the stream is committed."""
    __slots__ = ('parent', 'name', 'size', 'folder')

    def __init__(self, parent, name, size, folder):
        self.parent, self.name, self.size, self.folder = parent, name, size, folder


class WpdDevice:
    def __init__(self, vid_pid='vid_2207&pid_0011&mi_00', cache=None):
        try:
            import comtypes
            import comtypes.client
        except ImportError as exc:
            raise NotSupported('comtypes is missing: pip install comtypes') from exc
        self._comtypes = comtypes
        cache = Path(cache or os.environ.get('MTPROOT_WPD_CACHE', Path(__file__).with_name('.wpd-cache')))
        cache.mkdir(parents=True, exist_ok=True)
        comtypes.client.gen_dir = str(cache)
        self.api = comtypes.client.GetModule(r'C:\Windows\System32\PortableDeviceApi.dll')
        self.types = comtypes.client.GetModule(r'C:\Windows\System32\PortableDeviceTypes.dll')
        self.key = lambda pid: self.api._tagpropertykey(comtypes.GUID('{EF6B490D-5CD8-437A-AFFC-DA8B60EE4A3C}'), pid)
        self.PARENT, self.NAME, self.FORMAT, self.CONTENT_TYPE, self.SIZE, self.ORIGINAL_NAME = \
            [self.key(i) for i in (3, 4, 6, 7, 11, 12)]
        manager = comtypes.client.CreateObject(self.api.PortableDeviceManager, interface=self.api.IPortableDeviceManager)
        count = ctypes.c_ulong(0)
        get = manager._IPortableDeviceManager__com_GetDevices
        self._checked(get(None, ctypes.byref(count)))
        ids = (ctypes.c_wchar_p * count.value)()
        self._checked(get(ids, ctypes.byref(count)))
        targets = [ids[i] for i in range(count.value) if vid_pid in ids[i].lower()]
        if len(targets) != 1:
            raise NotSupported('expected exactly one pen MTP interface (%s), found %d - is the pen plugged in '
                               'and switched to file transfer?' % (vid_pid, len(targets)))
        self.device = comtypes.client.CreateObject(self.api.PortableDevice, interface=self.api.IPortableDevice)
        self.device.Open(targets[0], self._values())
        self.content = self.device.Content()
        self.properties = self.content.Properties()
        self._last_id = None
        self._pending = None

    # -- helpers ----------------------------------------------------------
    def _checked(self, hr):
        if hr < 0:
            raise OSError('HRESULT 0x%08x' % (hr & 0xffffffff))

    def _values(self):
        return self._comtypes.client.CreateObject(self.types.PortableDeviceValues,
                                                  interface=self.api.IPortableDeviceValues)

    @staticmethod
    def _parent_id(parent):
        return 'DEVICE' if parent in (ROOT, 0, None) else parent

    def _props(self, parent, name, traversal, size, folder):
        props = self._values()
        props.SetStringValue(self.PARENT, self._parent_id(parent))
        props.SetStringValue(self.NAME, name)
        props.SetStringValue(self.ORIGINAL_NAME, traversal)
        props.SetUnsignedLargeIntegerValue(self.SIZE, size)
        if folder:
            props.SetGuidValue(self.CONTENT_TYPE, self._guid('{27E2E392-A111-48E0-B0A1-A9B5A3C2A6D1}'))  # WPD_CONTENT_TYPE_FOLDER
        return props

    def _guid(self, text):
        return self._comtypes.GUID(text)

    # -- MtpClient-compatible surface -------------------------------------
    def storage_ids(self):
        return [0]

    def device_info(self):
        return {'backend': 'wpd', 'model': 'unknown (WPD does not expose GetDeviceInfo)',
                'operations': [], 'manufacturer': '', 'serial': '', 'device_version': ''}

    def object_handles(self, storage, parent=ROOT):
        enum = self.content.EnumObjects(0, self._parent_id(parent), None)
        out = []
        while True:
            obj = ctypes.c_wchar_p()
            fetched = ctypes.c_ulong(0)
            hr = enum._IEnumPortableDeviceObjectIDs__com_Next(1, ctypes.byref(obj), ctypes.byref(fetched))
            self._checked(hr)
            if not fetched.value:
                break
            out.append(obj.value)
            ctypes.windll.ole32.CoTaskMemFree(ctypes.cast(obj, ctypes.c_void_p))
        return out

    def object_info(self, handle):
        if isinstance(handle, _Pending):
            handle = self._last_id
        values = self.properties.GetValues(handle, None)
        info = {'name': '', 'size': 0, 'is_folder': False, 'parent': ROOT, 'format': P.FORMAT_UNDEFINED,
                'storage': 0, 'protection': 0, 'association_type': 0, 'created': '', 'modified': ''}
        for prop, field in ((self.NAME, 'name'), (self.ORIGINAL_NAME, 'name')):
            try:
                info[field] = values.GetStringValue(prop)
                break
            except Exception:
                continue
        try:
            info['size'] = int(values.GetUnsignedLargeIntegerValue(self.SIZE))
        except Exception:
            pass
        try:
            info['is_folder'] = bool(values.GetBoolValue(self.CONTENT_TYPE))
        except Exception:
            info['is_folder'] = False
        return info

    def get_object(self, handle):
        raise NotSupported('reading through WPD is not implemented; use the libusb backend or adb')

    def get_partial_object(self, handle, offset, size):
        raise NotSupported('reading through WPD is not implemented; use the libusb backend or adb')

    def send_object_info(self, storage, parent, name, size=0, folder=False):
        traversal = name
        base = name.rsplit('/', 1)[-1] or 'mtproot'
        if folder:
            props = self._props(parent, base, traversal, 0, True)
            create = getattr(self.content, '_IPortableDeviceContent__com_CreateObjectWithPropertiesOnly', None)
            if create is None:
                raise NotSupported('this WPD build has no CreateObjectWithPropertiesOnly')
            self._checked(create(props))
            return self._find_new(parent, base)
        self._pending = _Pending(parent, base, size, False)
        self._pending_traversal = traversal
        return self._pending

    def send_object(self, data):
        pending, self._pending = self._pending, None
        if pending is None:
            raise NotSupported('send_object without a preceding send_object_info')
        props = self._props(pending.parent, pending.name, self._pending_traversal, len(data), False)
        stream = ctypes.POINTER(self.api.IStream)()
        optimal = ctypes.c_ulong(0)
        self._checked(self.content._IPortableDeviceContent__com_CreateObjectWithPropertiesAndData(
            props, ctypes.byref(stream), ctypes.byref(optimal), None))
        stream.Write(data, len(data))
        stream.Commit(0)
        self._last_id = self._object_id_of(stream) or self._find_new(pending.parent, pending.name)
        return self._last_id

    def _object_id_of(self, stream):
        try:
            data_stream = stream.QueryInterface(self.api.IPortableDeviceDataStream)
            return data_stream.GetObjectID()
        except Exception:
            return None

    def _find_new(self, parent, name):
        for handle in self.object_handles(0, parent):
            if self.object_info(handle)['name'] == name:
                return handle
        return None

    def make_folder(self, storage, parent, name):
        return self.send_object_info(storage, parent, name, 0, folder=True)

    def send_partial_object(self, handle, offset, data):
        raise NotSupported('offset writes are not available through WPD; use the libusb backend')

    def delete_object(self, handle):
        ids = self._comtypes.client.CreateObject(self.api.PortableDeviceObjectIDs,
                                                 interface=self.api.IPortableDeviceObjectIDs)
        ids.Add(handle)
        self._checked(self.content.Delete(ids))

    def rename(self, handle, new_name):
        raise NotSupported('rename is not available through WPD; use the libusb backend')

    def truncate_object(self, handle, offset):
        raise NotSupported('truncate is not available through WPD; use the libusb backend')

    def close(self):
        try:
            self.device.Close()
        except Exception:
            pass

    def open(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
