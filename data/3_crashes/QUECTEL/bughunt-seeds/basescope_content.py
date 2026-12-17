"""basescope_content.py -- decode an AFL content-fuzz case for basescope_drive.

WHY THIS EXISTS
---------------
Two input dimensions drive the rehosted modem:

  * the SYMBOL WORD  -- a JSON list of BaseSCOPE message-type strings (RALPH_BS_TRACE);
    basescope_drive.fuzz_one() builds each message's content itself with build_pack_rec.
  * the message CONTENT -- the *bytes* of the messages, mutated by AFL++.

The AFL++ schema mutator (basescope-artifacts/fuzzer) works on an
Avro `MessageSeq` -- a WHOLE sequence of messages (each with rrc/nas_mm/nas_sm octets and
a `trunc` flag) plus a `context` bitfield -- and produces structure-aware mutations.  It
is a HOST process, so it can carry fastavro + pycrate.  The DRIVER, by contrast, runs
inside QEMU's embedded interpreter (no fastavro) and does its own PDCP/RLC/AS-security
framing with the LIVE session keys and the live DL COUNT/SN.

So the bridge must (a) NOT require fastavro in the driver, and (b) preserve the whole
MessageSeq rather than flattening it to one message -- the sequence, the per-message
`trunc`, and the `context` bits are all part of basescope's format.  This module is that
bridge: a frozen, dependency-free re-serialisation of the MessageSeq ("BSFZ").  The
mutator's afl_custom_post_process() REPACKAGES the mutated MessageSeq into it; the driver
decodes it and, at each message it drives, applies the matching override.

THE WIRE FORMAT -- "BSFZ" v2, frozen, dependency-free
-----------------------------------------------------
    b"BSFZ"                 magic
    u8   version            = 2
    u8   n_ctx              number of context bits
    n_ctx * u8              context bits (0/1)      -- basescope's `context` array
    u16  LE n_msgs          number of messages
    per message:
      u8   name_len         msg_name length
      name_len bytes        msg_name (UTF-8)        -- matched against the trace entry
      u8   rrc_ch           basescope RRC channel id (3 = DL-DCCH for post-fork SRB1)
      u16  LE rrc_len ; rrc bytes         cleartext RRC SDU (empty => no RRC override)
      u16  LE mm_len  ; nas_mm bytes      cleartext 5GMM (empty => none)
      u16  LE sm_len  ; nas_sm bytes      cleartext 5GSM (empty => none)
      u8   trunc            0/1=rrc/2=nas_mm/3=nas_sm -- truncate that layer to 0 bytes

Anything that does NOT start with b"BSFZ" is treated as a single RAW RRC SDU (one message,
name "", deepest-message target) -- so a hand-made octet seed also works.
"""
import struct

MAGIC = b"BSFZ"
VERSION = 3          # v3 == v2 + a MODE byte right after the version

# The seed generator and the AFL mutator both emit v3 (basescope-artifacts/peers/
# basescope_content.py); this reader has to match them byte for byte or the corpus is
# misparsed.  The mode selects how the EMBED driver replays a seed -- MODE_PREFIX_TARGET
# keys an in-RAM snapshot node -- and the QEMU rehost has no equivalent, so it reads the
# byte to stay in step with the layout and then IGNORES it.
#
# Ignoring the VERSION would not have been enough: v3 inserts a byte, so a v2 reader takes
# the mode as the context-bit count and every field after it is read at the wrong offset.
# It never raises -- it would just inject garbage while the campaign looked healthy.
MODE_FULL, MODE_PREFIX_TARGET = 1, 2

# `trunc` codes, straight from the Avro schema (schema.py): drop one layer entirely.
TRUNC_NONE, TRUNC_RRC, TRUNC_NAS_MM, TRUNC_NAS_SM = 0, 1, 2, 3


def _sanitize(s):
    return "".join(c for c in s.lower() if c.isalnum())


class Message(object):
    """One message's content override, mirroring one Avro `Message` record."""

    __slots__ = ("name", "rrc_ch", "rrc", "nas_mm", "nas_sm", "trunc")

    def __init__(self, name="", rrc_ch=3, rrc=b"", nas_mm=b"", nas_sm=b"", trunc=0):
        self.name = name or ""
        self.rrc_ch = rrc_ch
        self.rrc = bytes(rrc)
        self.nas_mm = bytes(nas_mm)
        self.nas_sm = bytes(nas_sm)
        self.trunc = trunc

    def provides_rrc(self):
        """True if this message carries an RRC-LAYER override for its entry.

        A message present in the MessageSeq IS an override for the entry it matches -- the
        cleartext RRC SDU the driver should inject (which BaseSCOPE then re-frames).  The
        RRC layer is used unless the seed put content in a NAS layer instead (nas_mm/nas_sm
        non-empty), which is a NAS-container re-nest we do NOT wire yet -- so those are the
        one documented not-yet-handled case and are left to build_pack_rec.  An RRC that a
        mutation SHRANK TO EMPTY is still an override (empty RRC is a legitimate fuzz input),
        which is why this does not test `self.rrc` for truthiness."""
        return not (self.nas_sm or self.nas_mm)

    #: Same predicate under the name the embed driver and the seed generator use.  The two
    #: codecs are meant to be one file; keeping both spellings lets the QEMU driver share
    #: logic with ue_drive without a rename sweep across either tree.
    rrc_only = provides_rrc

    def rrc_sdu(self):
        """The cleartext RRC SDU to inject, honouring `trunc`; None if NAS-layer only.

        The driver frames whatever it gets with the live PDCP/RLC/AS-security path, so the
        unit it wants is the cleartext RRC SDU.  For a DL-DCCH message the NAS layers ride
        INSIDE that SDU, so an RRC override subsumes them."""
        if not self.provides_rrc():
            return None
        if self.trunc == TRUNC_RRC:
            return b""
        return self.rrc

    def __repr__(self):
        return "Message(name=%r ch=%d rrc=%dB mm=%dB sm=%dB trunc=%d)" % (
            self.name, self.rrc_ch, len(self.rrc), len(self.nas_mm),
            len(self.nas_sm), self.trunc)


class Seq(object):
    """A decoded MessageSeq: `context` bits + a list of Message overrides."""

    __slots__ = ("context", "messages", "target")

    def __init__(self, messages=None, context=None, target=""):
        self.messages = messages or []
        self.context = context or []
        #: an optional selector (RALPH_BS_FUZZ_AT) RESTRICTING which trace entries may be
        #: overridden: a decimal trace index, or a name substring, or "" = no restriction.
        self.target = target or ""

    def _restricted(self, entry, trace_index, is_last):
        """Does `self.target` allow overriding this entry at all?"""
        t = self.target
        if not t:
            return True
        if t.lstrip("-").isdigit():
            return int(t) == trace_index
        return _sanitize(t) in _sanitize(entry)

    def override_for(self, entry, trace_index, pull_ordinal, is_last):
        """Return the Message whose content should replace `entry`, or None.

        Matching, in order:
          1. RALPH_BS_FUZZ_AT restriction (if set) must permit this entry.
          2. by NAME: a message whose (sanitised) msg_name is a substring of the entry.
          3. POSITIONAL fallback: the `pull_ordinal`-th message, when no name matches
             anything (generic seeds) -- so a single-message seq still applies.
          4. if there is exactly one content-bearing message and nothing matched, apply it
             to the DEEPEST driven message (is_last) -- the historical default.
        """
        if not self._restricted(entry, trace_index, is_last):
            return None
        se = _sanitize(entry)
        content = [m for m in self.messages if m.provides_rrc()]
        # 1. an explicit RALPH_BS_FUZZ_AT restriction with a single override -> apply it at
        #    each permitted entry, regardless of that message's own name (the operator has
        #    repointed it deliberately).
        if self.target and len(content) == 1:
            return content[0]
        # 2. by NAME: a message whose name is a substring of the entry.
        for m in self.messages:
            if m.name and _sanitize(m.name) and _sanitize(m.name) in se and m.provides_rrc():
                return m
        # 3. POSITIONAL fallback for a MULTI-message unnamed seq (i-th msg -> i-th pull).
        #    A single unnamed message is handled by rule 4 (deepest), not positionally.
        if (len(self.messages) > 1 and not any(m.name for m in self.messages)
                and 0 <= pull_ordinal < len(self.messages)):
            m = self.messages[pull_ordinal]
            return m if m.provides_rrc() else None
        # 4. a single UNNAMED content message defaults to the DEEPEST driven message.  A
        #    NAMED single message applies ONLY where its name matched (rule 2), never here,
        #    so it cannot double-apply to both its entry and the deepest.
        if len(content) == 1 and is_last and not content[0].name:
            return content[0]
        return None


# --------------------------------------------------------------------------- encode
def pack(messages, context=None, target=""):
    """Serialise a MessageSeq (list of Message, or list of dicts) into a BSFZ blob."""
    ctx = list(context or [])
    out = bytearray(MAGIC)
    out.append(VERSION)
    out.append(MODE_FULL)            # this side only ever drives a whole sequence
    out.append(len(ctx) & 0xff)
    out.extend(1 if b else 0 for b in ctx[:255])
    msgs = []
    for m in messages:
        if isinstance(m, dict):
            m = Message(m.get("msg_name", ""), m.get("rrc", {}).get("rrc_ch", 3),
                        m.get("rrc", {}).get("bytes", b""),
                        m.get("nas_mm", b""), m.get("nas_sm", b""), m.get("trunc", 0))
        msgs.append(m)
    out.extend(struct.pack("<H", len(msgs)))
    for m in msgs:
        nm = (m.name or "").encode("utf-8")[:255]
        out.append(len(nm))
        out.extend(nm)
        out.append(m.rrc_ch & 0xff)
        for field in (m.rrc, m.nas_mm, m.nas_sm):
            b = bytes(field)[:0xffff]
            out.extend(struct.pack("<H", len(b)))
            out.extend(b)
        out.append(m.trunc & 0xff)
    return out


def pack_single(rrc_sdu, name="", rrc_ch=3, target=""):
    """Convenience: a one-message MessageSeq carrying just an RRC SDU."""
    return pack([Message(name=name, rrc_ch=rrc_ch, rrc=rrc_sdu)], target=target)


# --------------------------------------------------------------------------- decode
def parse(buf):
    """Decode `buf` into a Seq, or None if there is nothing usable.  Never raises: a
    malformed blob degrades to a single raw RRC SDU, because the whole point is to survive
    whatever bytes AFL hands us."""
    if not buf:
        return None
    buf = bytes(buf)
    if not buf.startswith(MAGIC):
        return Seq([Message(rrc=buf)])            # raw octets -> deepest message's RRC
    try:
        off = 4
        ver = buf[off]; off += 1
        if ver >= 3:
            off += 1                 # mode byte: read past it, the rehost has no mode 2
        n_ctx = buf[off]; off += 1
        context = [bool(b) for b in buf[off:off + n_ctx]]; off += n_ctx
        (n_msgs,) = struct.unpack_from("<H", buf, off); off += 2
        messages = []
        for _ in range(n_msgs):
            nlen = buf[off]; off += 1
            name = buf[off:off + nlen].decode("utf-8", "replace"); off += nlen
            rrc_ch = buf[off]; off += 1
            fields = []
            for _f in range(3):
                (flen,) = struct.unpack_from("<H", buf, off); off += 2
                fields.append(buf[off:off + flen]); off += flen
            trunc = buf[off]; off += 1
            messages.append(Message(name, rrc_ch, fields[0], fields[1], fields[2], trunc))
        return Seq(messages, context)
    except Exception:
        return Seq([Message(rrc=buf[4:])])
