"""basescope_content.py -- decode an AFL content-fuzz case for basescope_drive.

WHY THIS EXISTS
---------------
Two input dimensions drive the rehosted modem:

  * the SYMBOL WORD  -- a JSON list of BaseSCOPE message-type strings (RALPH_BS_TRACE);
    basescope_drive.fuzz_one() builds each message's content itself with build_pack_rec.
  * the message CONTENT -- the *bytes* of the messages, mutated by AFL++.

The AFL++ schema mutator (basescope-artifacts/fuzzer) works on a
`MessageSeq` -- a WHOLE sequence of messages (each with rrc/nas_mm/nas_sm octets and a
`trunc` flag) plus a `context` bitfield -- and produces structure-aware mutations.  The
DRIVER runs inside an embedded interpreter with no third-party deps and does its own
PDCP/RLC/AS-security framing with the LIVE session keys and the live DL COUNT/SN.

This module is the format BOTH sides speak: a frozen, dependency-free serialisation of
the MessageSeq ("BSFZ").  It is the AFL corpus format, the mutator's input and output,
AND the driver's input -- one format end to end, so a corpus entry or a saved crash is
byte-for-byte what gets injected and can be replayed by feeding it to the UE on stdin.
It used to be only the driver's half, with the corpus in Avro and a post_process step
converting between the two; that split cost a decode+encode per exec and let the corpus
silently fill with blobs the mutator could no longer parse.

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
VERSION = 3          # v3 == v2 + a mode byte right after the version

# Seed modes (mirror schema.MODE_*).
#   MODE_FULL          msgs[] IS the whole trace: replay it in order, message i overriding
#                      the i-th driven entry.  Any message may carry mutated content.
#   MODE_PREFIX_TARGET msgs[0..n-2] are an immutable prefix keying an in-RAM snapshot node;
#                      only msgs[n-1] is mutated and injected.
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

    def rrc_only(self):
        """True if this override carries NO NAS layer, i.e. RRC is the only thing to inject.

        Every DL-DCCH message has an RRC layer -- a NAS message rides INSIDE one -- so the
        question that decides the driver's path is not "is there RRC?" but "is RRC all
        there is?":
          * rrc_only  -> inject `rrc` verbatim (nothing to re-nest or re-cipher).
          * otherwise -> nas_mm/nas_sm were fuzzed, so the driver re-nests them and
            re-ciphers against the live security context (ue_drive.build_override).
        An RRC that a mutation SHRANK TO EMPTY is still an override (empty RRC is a
        legitimate fuzz input), which is why this does not test `self.rrc` for truthiness."""
        return not (self.nas_sm or self.nas_mm)

    def rrc_sdu(self):
        """The cleartext RRC SDU to inject, honouring `trunc`; None if NAS-layer only.

        The driver frames whatever it gets with the live PDCP/RLC/AS-security path, so the
        unit it wants is the cleartext RRC SDU.  For a DL-DCCH message the NAS layers ride
        INSIDE that SDU, so an RRC override subsumes them."""
        if not self.rrc_only():
            return None
        if self.trunc == TRUNC_RRC:
            return b""
        return self.rrc

    def __repr__(self):
        return "Message(name=%r ch=%d rrc=%dB mm=%dB sm=%dB trunc=%d)" % (
            self.name, self.rrc_ch, len(self.rrc), len(self.nas_mm),
            len(self.nas_sm), self.trunc)


class Seq(object):
    """A decoded MessageSeq: `mode` + `context` bits + the list of Messages."""

    __slots__ = ("context", "messages", "mode")

    def __init__(self, messages=None, context=None, mode=MODE_FULL):
        self.messages = messages or []
        self.context = context or []
        self.mode = mode or MODE_FULL

    # `msgs` mirrors the word 1:1 (WAIT-Ns included as inert placeholders), so the driver
    # indexes it directly -- see fuzz_one.  There is deliberately no selection helper here:
    # after dropping ordinals and name matching there was no logic left to hide.


# --------------------------------------------------------------------------- encode
def pack(messages, context=None, mode=MODE_FULL):
    """Serialise a MessageSeq (list of Message, or list of dicts) into a BSFZ v3 blob."""
    ctx = list(context or [])
    out = bytearray(MAGIC)
    out.append(VERSION)
    out.append(int(mode) & 0xff)              # v3: mode byte follows the version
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


def pack_single(rrc_sdu, name="", rrc_ch=3, mode=MODE_FULL):
    """Convenience: a one-message MessageSeq carrying just an RRC SDU."""
    return pack([Message(name=name, rrc_ch=rrc_ch, rrc=rrc_sdu)], mode=mode)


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
        # v3 inserts a mode byte after the version; v2 blobs predate seed modes and are
        # always full-sequence.  Anything newer is read as v3 (best effort, never raises).
        if ver >= 3:
            mode = buf[off]; off += 1
        else:
            mode = MODE_FULL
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
        return Seq(messages, context, mode)
    except Exception:
        return Seq([Message(rrc=buf[4:])])
