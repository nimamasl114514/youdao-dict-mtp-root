"""USB / in-process transports for the raw MTP client.

LoopbackTransport  - talks to fake_responder.FakeResponder (self test, unit tests)
LibusbTransport    - real device over libusb (Linux, macOS, Android/OTG, Windows+WinUSB)
"""
import time

import mtpproto as P


class TransportError(Exception):
    pass


class Transport:
    def write(self, blob):
        raise NotImplementedError

    def read(self, timeout=10.0):
        raise NotImplementedError

    def close(self):
        pass


class LoopbackTransport(Transport):
    """Feeds containers straight into a FakeResponder and queues its answers."""

    def __init__(self, responder):
        self.responder = responder
        self.queue = []
        self.written = []

    def write(self, blob):
        self.written.append(blob)
        for out in self.responder.feed(blob):
            self.queue.append(out)

    def read(self, timeout=10.0):
        if not self.queue:
            raise TransportError('no answer from the loopback responder')
        return self.queue.pop(0)


class LibusbTransport(Transport):
    """Bulk transfers on the pen's MTP interface.

    The pen enumerates as vid 0x2207 / pid 0x0011 with the MTP function on the
    first interface (mi_00). Both the vendor-specific (0xFF) and the still
    image (0x06) interface classes are accepted.
    """

    def __init__(self, vid=0x2207, pid=0x0011, interface=None, timeout=10000, chunk=1 << 19):
        try:
            import usb.core
            import usb.util
        except ImportError as exc:                      # pragma: no cover - depends on host
            raise TransportError('pyusb is missing: pip install pyusb (and libusb-1.0)') from exc
        self._usb = usb
        self.timeout = timeout
        self.chunk = chunk
        dev = usb.core.find(idVendor=vid, idProduct=pid)
        if dev is None:
            raise TransportError('no USB device %04x:%04x - is the pen plugged in and in MTP mode?' % (vid, pid))
        self.dev = dev
        cfg = dev.get_active_configuration()
        candidates = []
        for intf in cfg:
            if interface is not None and intf.bInterfaceNumber != interface:
                continue
            if intf.bInterfaceClass in (0xFF, 0x06):
                candidates.append(intf)
        if not candidates:
            raise TransportError('no MTP/PTP interface on %04x:%04x' % (vid, pid))
        self.intf = candidates[0]
        self.ep_in = self.ep_out = self.ep_int = None
        for ep in self.intf:
            direction = usb.util.endpoint_direction(ep.bEndpointAddress)
            kind = usb.util.endpoint_type(ep.bmAttributes)
            if kind != usb.util.ENDPOINT_TYPE_BULK:
                if kind == usb.util.ENDPOINT_TYPE_INTR and direction == usb.util.ENDPOINT_IN:
                    self.ep_int = ep
                continue
            if direction == usb.util.ENDPOINT_IN:
                self.ep_in = ep
            else:
                self.ep_out = ep
        if self.ep_in is None or self.ep_out is None:
            raise TransportError('MTP interface has no bulk in/out pair')
        try:
            if dev.is_kernel_driver_active(self.intf.bInterfaceNumber):
                dev.detach_kernel_driver(self.intf.bInterfaceNumber)
        except Exception:
            pass                                    # not supported on every platform
        usb.util.claim_interface(dev, self.intf.bInterfaceNumber)

    def write(self, blob):
        for off in range(0, len(blob), self.chunk):
            self.dev.write(self.ep_out, blob[off:off + self.chunk], self.timeout)
        # The responder keeps reading until it sees a short or zero length packet, so a
        # data container whose size is a multiple of the packet size needs a ZLP.
        if len(blob) >= P.HEADER_SIZE and P.HEADER.unpack_from(blob, 0)[1] == P.DATA and len(blob) % 512 == 0:
            self.dev.write(self.ep_out, b'', self.timeout)

    def read(self, timeout=10.0):
        deadline = time.time() + timeout
        acc = b''
        want = None
        while True:
            remaining = max(0.05, deadline - time.time())
            try:
                block = self.dev.read(self.ep_in, 1 << 16, int(remaining * 1000))
            except Exception as exc:                    # usb.core.USBError / USBTimeoutError
                raise TransportError('bulk in failed: %s' % exc) from exc
            acc += bytes(block)
            if want is None and len(acc) >= P.HEADER_SIZE:
                want = P.HEADER.unpack_from(acc, 0)[0]
            if want is not None and len(acc) >= want:
                return acc[:want]
            if time.time() > deadline:
                raise TransportError('timed out waiting for a %s byte container (got %d)' % (want, len(acc)))

    def close(self):
        try:
            self._usb.util.release_interface(self.dev, self.intf.bInterfaceNumber)
            self._usb.util.dispose_resources(self.dev)
        except Exception:
            pass
