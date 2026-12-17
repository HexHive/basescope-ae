# eap.py -- mutate the EAP packet carried INSIDE a 5GMM message, in the EAP grammar.
#
# The third sub-mutator, alongside nas.py and rrc.py.  It exists because nas.py cannot do this
# job: its UNSUPPORTED_FIELDS list names "EAPMsg" and "EAP" explicitly, so every EAP container
# in the corpus is skipped by the NAS mutator and reaches the modem byte-identical to the seed.
#
# THE GRAMMAR IS NOT REIMPLEMENTED HERE.  eap_grammar.py (the packet model and 22 operators:
# attribute insert/drop/dup/reorder, length desync, type swap, ...) and eap_mutator.py (the
# afl-fuzz binding over them) sit next to this file, vendored from the rehost repo where they
# were first written for the standalone eap_container campaign.  This module is only the
# adapter between them and our corpus: eap_mutator works on a BARE EAP packet, while a seed
# carries EAP nested in a 5GMM message inside BSFZ, which is how a UE actually meets one.
#
# Vendored rather than imported across repos so EVERY target gets it.  The three FOSS UE fuzz
# images contain no rehost checkout, so a cross-repo import left EAP mutation silently
# unavailable on ueransim/srsue/oai -- the same class of "quietly does nothing" that the
# UNSUPPORTED_FIELDS skip already caused.
import eap_mutator as _M


def init(seed):
    """Seed the EAP mutator's RNG so a campaign is reproducible end to end."""
    _M.init(seed)


def _find(elt, name):
    """First sub-element called `name`, depth first.  pycrate Atoms are not iterable."""
    if getattr(elt, "_name", None) == name:
        return elt
    try:
        children = iter(elt)
    except TypeError:
        return None
    for c in children:
        hit = _find(c, name)
        if hit is not None:
            return hit
    return None


def eap_mutate(nas_bytes, add_nas_bytes=None, max_size=512):
    """Mutate the EAP packet inside a 5GMM message; return the new NAS bytes.

    Returns None when there is nothing to do -- the NAS message does not parse, it carries no
    EAP container (a 5G-AKA AuthenticationRequest carries RAND and AUTN, not EAP), or the
    grammar mutation came back unchanged.  The caller falls back to the ordinary NAS mutation
    on None, so "no EAP here" costs one parse and never a wasted exec.
    """
    if not nas_bytes:
        return None
    try:
        from pycrate_mobile.NAS5G import parse_NAS5G
        msg, _err = parse_NAS5G(bytes(nas_bytes), inner=True, sec_hdr=True, null_cipher=True)
        if msg is None:
            return None
        el = _find(msg, "EAP")
        if el is None:
            return None
        raw = el.to_bytes()

        # The donor for eap_mutator's cross-over operator, so it grafts a real ATTRIBUTE from
        # another corpus member rather than splicing bytes.  Resolved LAZILY -- lib.py passes a
        # callable -- so the splice candidate is not unpacked on the Authentication messages
        # that turn out to carry RAND/AUTN instead of EAP.
        donor = raw
        try:
            src = add_nas_bytes() if callable(add_nas_bytes) else add_nas_bytes
            if src:
                other, _e = parse_NAS5G(bytes(src), inner=True, sec_hdr=True, null_cipher=True)
                oel = _find(other, "EAP") if other is not None else None
                if oel is not None:
                    donor = oel.to_bytes()
        except Exception:
            pass

        new = bytes(_M.fuzz(raw, donor, max_size))
        if not new or new == raw:
            return None
        el.from_bytes(new)              # the enclosing EAPMsg's L is recomputed on to_bytes()
        return msg.to_bytes()
    except Exception:
        # Same contract as the other sub-mutators: never take the campaign down over one
        # unparseable input.
        return None
