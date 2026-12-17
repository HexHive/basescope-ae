#!/usr/bin/env python3
# bsfz_nas.py -- pull the INNER NAS PLAINTEXT out of a BSFZ seed.
#
# bsfz_drive.py stops at the RRC SDU, with the NAS already ciphered under basescope's own
# keys -- useless over the air, where the UE holds keys derived from the real AKA run.  The
# campaign's delivery path (QCORE_NAS_INJECT_HEX*) wants the plaintext instead: qcore
# re-protects it with the live context, so the MAC checks out.
#
# So: run the same fill (fill_nas_sm -> fill_nas_mm -> DLNASTransport plug) and stop
# BEFORE plug_sm_and_encrypt's cipher step.
import os, sys
BS = os.environ.get("BASESCOPE_SRC", "/mnt/ota-build/ota/basescope-src")
sys.path.insert(0, BS)
sys.path.insert(0, "/mnt/ota-build/ota/py")

import logging; logging.disable(logging.CRITICAL)
from bsfz_drive import Drive
import basescope_content as C
from NR.NAS.SM.context_fill import fill_nas_sm
from NR.NAS.MM.context_fill import fill_nas_mm
from pycrate_mobile.TS24501_FGMM import FGMMDLNASTransport

seed = sys.argv[1]
cfg = sys.argv[2] if len(sys.argv) > 2 else "/mnt/ota-build/ota/configs/quectel.yaml"
d = Drive(cfg)
seq = C.parse(open(seed, "rb").read())
ctx = seq.context
def b(i): return bool(ctx[i]) if i < len(ctx) else False
oc = {"mod_any": b(0), "mod_eap": b(1), "mod_auth": b(2), "mod_reg": b(3), "mod_dereg": b(4)}

for i, m in enumerate(seq.messages):
    if not (m.nas_mm or m.nas_sm):
        print("#%d %-52s ch=%d  RRC-ONLY %s" % (i, m.name[:52], m.rrc_ch, bytes(m.rrc).hex()))
        continue
    try:
        sm = m.nas_sm
        if sm:
            sm = fill_nas_sm(d.ue, sm, **oc) or m.nas_sm
        mm_msg, sec_hdr = fill_nas_mm(d.ue, m.nas_mm, **oc)
        if type(mm_msg) == FGMMDLNASTransport and sm:
            serial = sm if type(sm) == bytes else sm.to_bytes()
            mm_msg["PayloadContainerType"].set_val(None)
            mm_msg["PayloadContainerType"].set_val({"V": 1})
            mm_msg["PayloadContainer"].set_val({"V": serial, "L": len(serial)})
        plain = mm_msg.to_bytes()
        print("#%d %-52s ch=%d sec_hdr=%d %3dB %s" % (i, m.name[:52], m.rrc_ch, sec_hdr, len(plain), plain.hex()))
    except Exception as e:
        print("#%d %-52s ch=%d  FILL-FAILED (%s)" % (i, m.name[:52], m.rrc_ch, type(e).__name__))
