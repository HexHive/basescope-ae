#!/usr/bin/env bash
# Is a code site actually IN the firmware the device runs?
#
# Ask this BEFORE building a probe for it, and before recording an OTA negative for a site
# taken from the rehost.  The rehost image and the flashed image are the same size and differ
# in only 0.1% of bytes, but that difference is a ~18 KB window at 0x9065a00c..0x9065e9cf
# that exists ONLY in the rehost -- and the UNILOG site, 99.6% of the bughunt crash records,
# lives inside it.  A crash run against absent code looks exactly like a bug that did not fire.
#
#   ./check_site_present.sh 0x9065d91a [more addrs...]
#
# The CP must be RUNNING (AT+CPIN? = READY): an unloaded CP reads 'A' everywhere, which is
# the same answer for the wrong reason.  0x8fd139de is read as a control for exactly that.
set -u
cd /mnt/overwrite-module/modem_control/pylib || exit 2
AT=$(timeout 25 python3 /mnt/ralph/at.py 'AT+CPIN?' 2>/dev/null | grep -oE READY)
[ "$AT" = READY ] || { echo "CP not running -- reflash first, or every address reads 'A'"; exit 3; }
python3 - "$@" <<'PY'
import sys; sys.path.insert(0,'.')
import modem as M
addrs = [int(a,16) for a in sys.argv[1:]] or [0x9065d91a]
ctrl = bytes(M.read_modem_mem(0x8fd139de,16)).hex()
print("control 0x8fd139de = %s  %s" % (ctrl, "OK" if set(ctrl)!={'4','1'} else "SUSPECT (view unloaded?)"))
for va in addrs:
    d = bytes(M.read_modem_mem(va,16)).hex()
    print("%s = %s  %s" % (hex(va), d, "ABSENT ('A' fill)" if d == '41'*16 else "present"))
PY
