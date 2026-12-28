#!/usr/bin/env python3
"""mtproot - root filesystem access on a Youdao dictionary pen over MTP.

The pen's MTP responder joins "<parent folder>/<name>" without sanitising, so a
name such as "../../../../tmp/x" lands outside the exported storage, written by a
daemon that runs as root. Start with "selftest" (no device needed), then "doctor".
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

import mtpproto as P
from primitives import Refused, RootFs
from transport import TransportError
from wpdbackend import NotSupported

MARKER = '/tmp/.adb_auth_verified'

HOOK_TEMPLATE = """#!/bin/sh
# mtproot persistent unlock hook (written over MTP, no adb involved)
# Re-creates the marker the pen's adb gate looks for, so the unlock survives reboots.
MARK=%s
[ -e "$MARK" ] || : > "$MARK" 2>/dev/null
exit 0
"""


def find_adb():
    return os.environ.get('MTPROOT_ADB') or shutil.which('adb') or shutil.which('adb.exe')


def fail(what, why, fix):
    sys.stderr.write('error: %s\n  why: %s\n  fix: %s\n' % (what, why, fix))
    return 2


# -- backends -------------------------------------------------------------
def open_device(backend):
    if backend in ('auto', 'wpd') and os.name == 'nt':
        from wpdbackend import WpdDevice
        return WpdDevice().open()
    if backend == 'wpd':
        raise Refused('the WPD backend only exists on Windows; use --backend libusb')
    from mtpclient import MtpClient
    from transport import LibusbTransport
    return MtpClient(LibusbTransport()).open()


def precheck(args, path, what):
    """Refuse dangerous targets before any hardware is touched."""
    from primitives import DANGEROUS_PREFIXES
    if not args.allow_dangerous and path.startswith(DANGEROUS_PREFIXES):
        raise Refused('%s: %s is a device/kernel path; pass --allow-dangerous if you really mean it' % (what, path))


def make_fs(args, device=None):
    device = device or open_device(args.backend)
    journal = args.journal or os.path.join(os.getcwd(), 'mtproot-journal.jsonl')
    return device, RootFs(device, ups=args.ups, journal=journal, allow_dangerous=args.allow_dangerous)


# -- commands -------------------------------------------------------------
def cmd_selftest(args):
    from fake_responder import build_sandbox
    from mtpclient import MtpClient
    from transport import LoopbackTransport

    checks = []

    def check(name, fn):
        try:
            detail = fn()
            checks.append((name, 'ok', detail))
        except Exception as exc:                       # noqa: BLE001 - report, do not crash
            checks.append((name, 'FAIL', '%s: %s' % (type(exc).__name__, exc)))

    base = tempfile.mkdtemp(prefix='mtproot-selftest-')
    responder = build_sandbox(os.path.join(base, 'dev'))
    client = MtpClient(LoopbackTransport(responder)).open()
    fs = RootFs(client, journal=os.path.join(base, 'journal.jsonl'))

    def host(vpath):
        return os.path.join(base, 'dev', vpath.lstrip('/').replace('/', os.sep))

    check('traversal available', lambda: 'yes' if fs.selfcheck()['traversal'] else (_ for _ in ()).throw(AssertionError('no traversal')))
    check('write marker', lambda: (fs.write(MARKER, b''), 'created %s' % MARKER)[1])
    check('marker on disk', lambda: 'size %d' % os.path.getsize(host(MARKER)))
    check('oracle: existing path', lambda: 'True' if fs.exists('/etc/init.d/S99_run_test_scripts') is True else (_ for _ in ()).throw(AssertionError('wrong')))
    check('oracle: missing path', lambda: 'False' if fs.exists('/etc/init.d/nope') is False else (_ for _ in ()).throw(AssertionError('wrong')))
    check('oracle leaves nothing behind', lambda: 'clean' if not os.listdir(host('/tmp')) or os.listdir(host('/tmp')) == ['.adb_auth_verified'] else (_ for _ in ()).throw(AssertionError('leftovers')))
    check('write is verified', lambda: (fs.write('/tmp/verified.bin', b'x' * 2048), 'size %d' % fs.stat(fs.ops[-1]['handle'])['size'])[1])
    check('truncation is refused', lambda: 'refused' if _raises(lambda: fs.write('/etc/init.d/S99_run_test_scripts', b'x')) else (_ for _ in ()).throw(AssertionError('allowed')))
    check('delete outside the storage', lambda: (open(host('/tmp/victim'), 'wb').write(b'x'), fs.delete('/tmp/victim'), 'removed')[2])
    check('move into /tmp', lambda: (fs.move(fs.c.upload(fs.storage, P.ROOT, 'payload', b'#!/bin/sh\n'), '/tmp/installed.sh'), 'moved')[1])
    check('dangerous paths refused', lambda: 'refused' if _raises(lambda: fs.write('/dev/block/mmcblk0p1', b'\0')) else (_ for _ in ()).throw(AssertionError('allowed')))

    patched = build_sandbox(os.path.join(base, 'patched'), sanitize=True)
    pclient = MtpClient(LoopbackTransport(patched)).open()
    pfs = RootFs(pclient)
    check('patched responder is detected', lambda: 'no traversal' if not pfs.selfcheck()['traversal'] else (_ for _ in ()).throw(AssertionError('false positive')))

    width = max(len(name) for name, _, _ in checks)
    for name, status, detail in checks:
        print('%-*s  %-4s  %s' % (width, name, status, detail))
    client.close()
    pclient.close()
    shutil.rmtree(base, ignore_errors=True)
    bad = [c for c in checks if c[1] != 'ok']
    print('\n%d/%d checks passed' % (len(checks) - len(bad), len(checks)))
    return 1 if bad else 0


def _raises(fn):
    try:
        fn()
    except Exception:
        return True
    return False


def cmd_doctor(args):
    rows = []
    rows.append(('python', sys.version.split()[0], 'ok'))
    try:
        import usb
        rows.append(('pyusb', usb.__version__, 'ok'))
    except ImportError:
        rows.append(('pyusb', 'missing', 'pip install pyusb  (raw MTP backend)'))
    try:
        import comtypes
        rows.append(('comtypes', comtypes.__version__, 'ok'))
    except ImportError:
        rows.append(('comtypes', 'missing', 'pip install comtypes  (Windows WPD backend)'))
    adb = find_adb()
    rows.append(('adb', adb or 'missing',
                 'ok' if adb else 'install platform-tools, or set MTPROOT_ADB to the full path'))
    try:
        device = open_device(args.backend)
        fs = RootFs(device, ups=args.ups)
        check = fs.selfcheck()
        rows.append(('device', 'storage %s' % fs.storage, 'ok'))
        rows.append(('write in storage', str(check['in_storage']), 'ok' if check['in_storage'] else 'storage is read only'))
        rows.append(('path traversal', str(check['traversal']),
                     'ok' if check['traversal'] else 'patched responder, or the storage root is the filesystem root'))
        device.close()
    except Exception as exc:                            # noqa: BLE001
        rows.append(('device', '%s: %s' % (type(exc).__name__, exc), 'plug the pen in, switch it to file transfer, then retry'))
    for name, value, note in rows:
        print('%-18s %-28s %s' % (name, value, note))
    return 0


def cmd_info(args):
    device, fs = make_fs(args)
    info = device.device_info()
    out = {'backend': args.backend, 'device': info, 'storage_ids': device.storage_ids(),
           'selfcheck': fs.selfcheck()}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    device.close()
    return 0


def cmd_tree(args):
    device, fs = make_fs(args)
    for item in fs.tree(max_depth=args.depth):
        print('%s%-10d %s' % ('  ' * item['path'].count('/'), item['size'],
                              item['path'] + ('/' if item['folder'] else '')))
    device.close()
    return 0


def cmd_probe(args):
    device, fs = make_fs(args)
    state = fs.exists(args.path)
    print(json.dumps({'path': args.path, 'exists': state,
                      'meaning': {True: 'exists', False: 'does not exist',
                                  None: 'unknown: the parent is not writable or is not a directory'}[state]},
                     ensure_ascii=False))
    device.close()
    return 0


def cmd_unlock(args):
    device, fs = make_fs(args)
    fs.write(args.marker, b'', force=True)
    print('wrote %s (0 bytes)' % args.marker)
    device.close()
    adb = find_adb()
    if not adb:
        print('adb not found: cannot confirm the unlock from here (set MTPROOT_ADB to the full path)')
        return 0
    out = subprocess.run([adb, '-d', 'shell', 'id'], capture_output=True, timeout=15)
    text = (out.stdout + out.stderr).decode(errors='replace').strip()
    print('adb says: %s' % text)
    return 0 if 'uid=0(root)' in text else 1


def cmd_persist(args):
    if not args.hook:
        return fail('no hook path given', 'the boot hook path differs per firmware',
                    'run "mtproot tree" and look for a scripts directory the stock init runs, then pass --hook')
    device, fs = make_fs(args)
    payload = (HOOK_TEMPLATE % args.marker).encode()
    if fs.exists(args.hook) is True and not args.force:
        device.close()
        return fail('%s already exists' % args.hook, 'overwriting it would destroy whatever is there',
                    'pass --force if that is what you want')
    handle = fs.write(args.hook, payload, force=args.force)
    print('wrote %s (%d bytes, handle %s)' % (args.hook, len(payload), handle))
    print('note: files created over MTP are mode 0600, so the hook must be started with "sh <file>", not executed directly')
    device.close()
    return 0


def cmd_write(args):
    precheck(args, args.path, 'write')
    device, fs = make_fs(args)
    data = open(args.local, 'rb').read()
    handle = fs.write(args.path, data, force=args.force)
    print('wrote %s (%d bytes, handle %s)' % (args.path, len(data), handle))
    device.close()
    return 0


def cmd_mkdir(args):
    precheck(args, args.path, 'mkdir')
    device, fs = make_fs(args)
    print('created %s (handle %s)' % (args.path, fs.mkdir(args.path)))
    device.close()
    return 0


def cmd_delete(args):
    precheck(args, args.path, 'delete')
    device, fs = make_fs(args)
    fs.delete(args.path, force=args.force)
    print('deleted %s (content is gone: the responder truncates before unlinking)' % args.path)
    device.close()
    return 0


def cmd_move(args):
    precheck(args, args.path, 'move')
    device, fs = make_fs(args)
    print('moved handle %s to %s' % (args.handle, fs.move(args.handle, args.path)))
    device.close()
    return 0


def cmd_journal(args):
    path = args.journal or os.path.join(os.getcwd(), 'mtproot-journal.jsonl')
    if not os.path.exists(path):
        print('no journal at %s' % path)
        return 0
    for line in open(path, encoding='utf-8'):
        print(line.rstrip())
    return 0


SHORT_HELP = """mtproot - root filesystem access on a Youdao dictionary pen over MTP

  selftest    prove the whole chain against the built-in fake pen (no device)
  doctor      check python deps, adb, the device and the traversal itself
  info        GetDeviceInfo + capability self check
  tree        list the exported storage (the only read channel that needs no root)
  probe P     non destructive: does device path P exist?
  unlock      write /tmp/.adb_auth_verified and verify with adb
  persist     write a boot hook so the unlock survives reboots
  write P F   create or overwrite a device file (refuses to truncate)
  mkdir P / delete P / move H P / journal    see README.md

options: --backend {auto,libusb,wpd}  --ups N  --journal PATH  --allow-dangerous
every command has its own --help; safety notes and the full list are in README.md
"""


# -- argument parsing -----------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(prog='mtproot', add_help=False)
    p.add_argument('-h', '--help', action='store_true', help=argparse.SUPPRESS)
    p.add_argument('--backend', choices=('auto', 'libusb', 'wpd'), default='auto',
                   help='auto: WPD on Windows, raw USB elsewhere (default: auto)')
    p.add_argument('--ups', type=int, default=8, help='how many ../ to prefix (default: 8)')
    p.add_argument('--journal', help='where to append the mutation journal (default: ./mtproot-journal.jsonl)')
    p.add_argument('--allow-dangerous', action='store_true',
                   help='permit writes to /dev, /proc, /sys (you can brick the pen)')
    sub = p.add_subparsers(dest='command', required=False, metavar='<command>')

    sub.add_parser('selftest', help=argparse.SUPPRESS).set_defaults(func=cmd_selftest)
    sub.add_parser('doctor', help=argparse.SUPPRESS).set_defaults(func=cmd_doctor)
    sub.add_parser('info', help=argparse.SUPPRESS).set_defaults(func=cmd_info)

    t = sub.add_parser('tree', help=argparse.SUPPRESS)
    t.add_argument('--depth', type=int, default=8)
    t.set_defaults(func=cmd_tree)

    pr = sub.add_parser('probe', help=argparse.SUPPRESS)
    pr.add_argument('path')
    pr.set_defaults(func=cmd_probe)

    u = sub.add_parser('unlock', help=argparse.SUPPRESS)
    u.add_argument('--marker', default=MARKER)
    u.set_defaults(func=cmd_unlock)

    ps = sub.add_parser('persist', help=argparse.SUPPRESS)
    ps.add_argument('--hook', help='device path the stock init runs, e.g. /userdata/test_scripts/10-mtproot.sh')
    ps.add_argument('--marker', default=MARKER)
    ps.add_argument('--force', action='store_true')
    ps.set_defaults(func=cmd_persist)

    w = sub.add_parser('write', help=argparse.SUPPRESS)
    w.add_argument('path')
    w.add_argument('local')
    w.add_argument('--force', action='store_true', help='allow truncating an existing file')
    w.set_defaults(func=cmd_write)

    m = sub.add_parser('mkdir', help=argparse.SUPPRESS)
    m.add_argument('path')
    m.set_defaults(func=cmd_mkdir)

    d = sub.add_parser('delete', help=argparse.SUPPRESS)
    d.add_argument('path')
    d.add_argument('--force', action='store_true', help='delete even if existence cannot be confirmed')
    d.set_defaults(func=cmd_delete)

    mv = sub.add_parser('move', help=argparse.SUPPRESS)
    mv.add_argument('handle')
    mv.add_argument('path')
    mv.set_defaults(func=cmd_move)

    sub.add_parser('journal', help=argparse.SUPPRESS).set_defaults(func=cmd_journal)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if getattr(args, 'help', False) or not getattr(args, 'command', None):
        sys.stdout.write(SHORT_HELP)
        return 0 if getattr(args, 'help', False) else 2
    try:
        return args.func(args)
    except Refused as exc:
        return fail('refused', str(exc), 'adjust the arguments, or pass --force / --allow-dangerous if you mean it')
    except P.MtpError as exc:
        return fail('the device rejected the operation', str(exc),
                    'run "mtproot doctor" - a patched responder answers ACCESS_DENIED to every traversal')
    except (TransportError, NotSupported) as exc:
        return fail('no usable MTP device', str(exc),
                    'plug the pen in, switch it to file transfer, or try --backend libusb')
    except Exception as exc:                            # noqa: BLE001
        return fail('%s: %s' % (type(exc).__name__, exc), 'the device or the transport failed',
                    'run "mtproot doctor", then retry; keep the full output if it persists')


if __name__ == '__main__':
    sys.exit(main())
