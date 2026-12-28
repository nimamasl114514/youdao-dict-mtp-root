"""Raw MTP initiator: one method per operation the pen's responder implements.

The device is a uMTP-Responder style daemon, so the operations below are the
ones its dispatcher answers (see research/umtp_src, mtp_support_def.c).
"""
import mtpproto as P


class MtpClient:
    def __init__(self, transport, session=1):
        self.t = transport
        self.session = session
        self.tx = 0
        self.events = []
        self._opened = False

    # -- plumbing ---------------------------------------------------------
    def _exchange(self, code, params=(), data=None):
        self.tx += 1
        txid = self.tx
        self.t.write(P.container(P.COMMAND, code, txid, b'', params))
        if data is not None:
            self.t.write(P.container(P.DATA, code, txid, data))
        payload = None
        while True:
            blob = self.t.read()
            kind, rcode, rtx, rparams, rpayload = P.parse_container(blob)
            if rtx != txid:
                continue                            # stale container, ignore
            if kind == P.EVENT:
                self.events.append((rcode, rparams))
                continue
            if kind == P.DATA:
                payload = rpayload
                continue
            if kind == P.RESPONSE:
                if rcode != P.R_OK:
                    raise P.MtpError(rcode, code)
                return rparams, payload
            raise P.MtpError(P.R_GENERAL_ERROR, code)

    # -- session ----------------------------------------------------------
    def open(self):
        self._exchange(P.OP_OPEN_SESSION, (self.session,))
        self._opened = True
        return self

    def close(self):
        if self._opened:
            try:
                self._exchange(P.OP_CLOSE_SESSION)
            finally:
                self._opened = False
        self.t.close()

    def __enter__(self):
        return self.open()

    def __exit__(self, *exc):
        self.close()

    # -- queries ----------------------------------------------------------
    def device_info(self):
        _, data = self._exchange(P.OP_GET_DEVICE_INFO)
        return P.device_info_fields(data)

    def storage_ids(self):
        _, data = self._exchange(P.OP_GET_STORAGE_IDS)
        return P.parse_array(data)[0]

    def object_handles(self, storage, parent=P.ROOT):
        _, data = self._exchange(P.OP_GET_OBJECT_HANDLES, (storage, P.ALL_FORMATS, parent))
        return P.parse_array(data)[0] if data else []

    def object_info(self, handle):
        _, data = self._exchange(P.OP_GET_OBJECT_INFO, (handle,))
        return P.parse_object_info(data)

    def stat(self, handle):
        return self.object_info(handle)

    def get_object(self, handle):
        _, data = self._exchange(P.OP_GET_OBJECT, (handle,))
        return data or b''

    def get_partial_object(self, handle, offset, size):
        params, data = self._exchange(P.OP_GET_PARTIAL_OBJECT, (handle, offset, size))
        return data or b''

    # -- mutations --------------------------------------------------------
    def send_object_info(self, storage, parent, name, size=0, folder=False):
        dataset = P.object_info_dataset(storage, name, size, 0 if parent == P.ROOT else parent, folder)
        params, _ = self._exchange(P.OP_SEND_OBJECT_INFO, (storage, parent), dataset)
        return params[2]

    def send_object(self, data):
        self._exchange(P.OP_SEND_OBJECT, (), data)

    def send_partial_object(self, handle, offset, data):
        self._exchange(P.OP_SEND_PARTIAL_OBJECT, (handle, offset & 0xFFFFFFFF, offset >> 32, len(data)), data)

    def delete_object(self, handle):
        self._exchange(P.OP_DELETE_OBJECT, (handle, 0))

    def rename(self, handle, new_name):
        self._exchange(P.OP_SET_OBJECT_PROP_VALUE, (handle, P.PROP_OBJECT_FILE_NAME), P.mtp_string(new_name))

    def truncate_object(self, handle, offset):
        self._exchange(P.OP_TRUNCATE_OBJECT, (handle, offset & 0xFFFFFFFF, offset >> 32))

    # -- convenience ------------------------------------------------------
    def find_child(self, storage, parent, name):
        for handle in self.object_handles(storage, parent):
            info = self.object_info(handle)
            if info['name'] == name:
                return handle, info
        return None, None

    def upload(self, storage, parent, name, data):
        handle = self.send_object_info(storage, parent, name, len(data))
        self.send_object(data)
        return handle

    def make_folder(self, storage, parent, name):
        return self.send_object_info(storage, parent, name, 0, folder=True)
