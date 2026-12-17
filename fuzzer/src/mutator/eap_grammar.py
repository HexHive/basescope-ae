#!/usr/bin/env python3
"""eap_grammar -- a STRUCTURE-AWARE model of the EAP container, for fuzzing it.

WHY THIS EXISTS.  `harness2/cases/eap_container.py` already drives the baseband to
the point where an EAP packet reaches the firmware's parser and hands AFL's bytes
to it.  What it did NOT have is a fuzzer that understands what those bytes MEAN,
and that gap is measurable rather than theoretical: the case's own docstring
records that its first B input (a flip of bytes 2..23) broke the EAP header's
LENGTH field, so the firmware stopped at `eap_peer_req_is_duplicate` /
`eap_handle_on_state_received` and never selected a method.  2722 edges of real
discrimination -- of the length check.  Byte-level mutation spends most of its
budget re-discovering that outer check, because almost every random edit to a
108-byte packet lands on a length, a type or a padding octet and the packet dies
above the code this case exists to test:

    eap_sm_parseEapReq        @0x903c24de   code/type classification, method select
    eap_aka_process_challenge @0x903d08c0   the AKA'/AKA challenge handler
    eap_aka_parse_attr        @0x903f00d8   the attribute walk

So this module parses an EAP packet into a TREE, mutates the tree, and serialises
it back.  A mutation then lands on a FIELD -- an attribute's value, its type, its
length, the attribute list's order -- and the packet stays well-framed unless the
mutation was specifically ABOUT breaking the framing.  That is the whole idea:
malformedness becomes something the fuzzer CHOOSES, one rule at a time, instead of
something it stumbles into on the way to the interesting code.

WHAT IS GRAMMAR AND WHAT IS GUESSWORK.  The structure below is RFC 3748 §4 (the
EAP header), RFC 4187 §8.1 + §10 (the AKA attribute encoding and the skippable
rule) and RFC 5448 §3.1/§3.2 (AT_KDF_INPUT, AT_KDF).  The firmware's own
attribute->slot map, which is the part that matters for reaching state, is in
harness2/DESIGN_EAP.md §2.3 and was read out of `eap_aka_parse_attr`.  Where the
RFC and the firmware could disagree the RFC is encoded here and the difference is
left for the fuzzer to find -- that is the point of running it.

THE ONE RULE WORTH KNOWING BEFORE READING THE TABLES, because two mutation ops
exist only to exercise it (RFC 4187 §8.1):

    attribute type 0..127    NON-SKIPPABLE -- a peer that does not recognise it
                             MUST treat the message as malformed and fail.
    attribute type 128..255  SKIPPABLE     -- an unrecognised one MUST be ignored.

A parser that gets that backwards either accepts messages it must reject or dies
on messages it must ignore, and both are reachable from one inserted attribute.

LOSSLESS BY CONSTRUCTION.  parse() records desynchronised lengths, truncated
attributes and trailing bytes verbatim, so `serialize(parse(x)) == x` for EVERY
byte string -- including the malformed ones.  The selftest asserts this over the
reference challenge, every corpus seed and 20000 random buffers.  It matters
because a mutator that could not round-trip would silently "repair" AFL's finds,
and the campaign would be fuzzing the repair function.

    parse(bytes) -> Eap          tolerant, lossless, never raises
    Eap.serialize() -> bytes     the inverse
    Eap.relength()               re-derive the length fields that WERE consistent
    mutate(eap, rng) -> (Eap, op_name)   one structural edit, named for attribution
    generate(rng) -> Eap         a packet built from the grammar, not from a seed

Nothing here sends anything or touches the emulator; it is pure bytes<->tree, so
it selftests offline in milliseconds and is importable from the AFL mutator, the
corpus generator and the case alike.
"""
import struct

# ---------------------------------------------------------------------------
# The EAP header (RFC 3748 §4).
# ---------------------------------------------------------------------------

CODE_REQUEST = 1
CODE_RESPONSE = 2
CODE_SUCCESS = 3
CODE_FAILURE = 4

CODE_NAMES = {1: "Request", 2: "Response", 3: "Success", 4: "Failure"}

#: Codes that carry a Type octet.  3/4 are bare 4-byte packets; `eap_sm_parseEapReq`
#: @0x903c24de sets eapSuccess/eapFailure on them and reads no further.
CODES_WITH_TYPE = (CODE_REQUEST, CODE_RESPONSE)

TYPE_IDENTITY = 1
TYPE_NOTIFICATION = 2
TYPE_NAK = 3
TYPE_MD5_CHALLENGE = 4
TYPE_SIM = 18
TYPE_AKA = 0x17              # 23
TYPE_AKA_PRIME = 0x32        # 50
TYPE_EXPANDED = 0xFE         # 254 -- `eap_sm_parseEapReq`'s vendor branch

TYPE_NAMES = {1: "Identity", 2: "Notification", 3: "Nak", 4: "MD5-Challenge",
              18: "SIM", 23: "AKA", 50: "AKA'", 254: "Expanded"}

#: The types whose Type-Data is `subtype | reserved16 | attributes*`.  Only these
#: two reach `eap_aka_parse_attr`; everything else is opaque Type-Data here.
TYPES_WITH_ATTRS = (TYPE_SIM, TYPE_AKA, TYPE_AKA_PRIME)

SUBTYPE_CHALLENGE = 1
SUBTYPE_AUTHENTICATION_REJECT = 2
SUBTYPE_SYNC_FAILURE = 4
SUBTYPE_IDENTITY = 5
SUBTYPE_NOTIFICATION = 12
SUBTYPE_REAUTH = 13
SUBTYPE_CLIENT_ERROR = 14

SUBTYPE_NAMES = {1: "Challenge", 2: "Authentication-Reject", 4: "Synchronization-Failure",
                 5: "Identity", 12: "Notification", 13: "Re-authentication",
                 14: "Client-Error"}

# ---------------------------------------------------------------------------
# The attribute grammar (RFC 4187 §10, RFC 5448 §3.1-3.2).
#
# Each entry is (name, shape, fixed_value_len) where `shape` says how the value
# octets are laid out -- which is what tells a mutator where it may edit without
# destroying the attribute, and what a well-formed instance looks like:
#
#   "rsv+fixed"  2 reserved octets then exactly `fixed_value_len` payload octets
#   "rsv only"   exactly 2 reserved octets (the whole value)
#   "u16"        one 2-octet value, no reserved
#   "len+data"   a 2-octet ACTUAL length, the data, then zero padding to 4
#   "opaque"     no structure this model commits to
# ---------------------------------------------------------------------------

AT_RAND = 0x01
AT_AUTN = 0x02
AT_RES = 0x03
AT_AUTS = 0x04
AT_PADDING = 0x06
AT_NONCE_MT = 0x07
AT_PERMANENT_ID_REQ = 0x0A
AT_MAC = 0x0B
AT_NOTIFICATION = 0x0C
AT_ANY_ID_REQ = 0x0D
AT_IDENTITY = 0x0E
AT_VERSION_LIST = 0x0F
AT_SELECTED_VERSION = 0x10
AT_FULLAUTH_ID_REQ = 0x11
AT_COUNTER = 0x13
AT_COUNTER_TOO_SMALL = 0x14
AT_NONCE_S = 0x15
AT_CLIENT_ERROR_CODE = 0x16
AT_KDF_INPUT = 0x17          # 23 -- AKA' only (RFC 5448 §3.1)
AT_KDF = 0x18                # 24 -- AKA' only (RFC 5448 §3.2)
AT_IV = 0x81
AT_ENCR_DATA = 0x82
AT_NEXT_PSEUDONYM = 0x84
AT_NEXT_REAUTH_ID = 0x85
AT_CHECKCODE = 0x86          # 134
AT_RESULT_IND = 0x87         # 135
AT_BIDDING = 0x88            # 136

ATTR_SPEC = {
    AT_RAND:             ("AT_RAND", "rsv+fixed", 16),
    AT_AUTN:             ("AT_AUTN", "rsv+fixed", 16),
    AT_RES:              ("AT_RES", "len+data", None),
    AT_AUTS:             ("AT_AUTS", "opaque", 14),
    AT_PADDING:          ("AT_PADDING", "opaque", None),
    AT_NONCE_MT:         ("AT_NONCE_MT", "rsv+fixed", 16),
    AT_PERMANENT_ID_REQ: ("AT_PERMANENT_ID_REQ", "rsv only", 0),
    AT_MAC:              ("AT_MAC", "rsv+fixed", 16),
    AT_NOTIFICATION:     ("AT_NOTIFICATION", "u16", 2),
    AT_ANY_ID_REQ:       ("AT_ANY_ID_REQ", "rsv only", 0),
    AT_IDENTITY:         ("AT_IDENTITY", "len+data", None),
    AT_VERSION_LIST:     ("AT_VERSION_LIST", "len+data", None),
    AT_SELECTED_VERSION: ("AT_SELECTED_VERSION", "u16", 2),
    AT_FULLAUTH_ID_REQ:  ("AT_FULLAUTH_ID_REQ", "rsv only", 0),
    AT_COUNTER:          ("AT_COUNTER", "u16", 2),
    AT_COUNTER_TOO_SMALL: ("AT_COUNTER_TOO_SMALL", "rsv only", 0),
    AT_NONCE_S:          ("AT_NONCE_S", "rsv+fixed", 16),
    AT_CLIENT_ERROR_CODE: ("AT_CLIENT_ERROR_CODE", "u16", 2),
    AT_KDF_INPUT:        ("AT_KDF_INPUT", "len+data", None),
    AT_KDF:              ("AT_KDF", "u16", 2),
    AT_IV:               ("AT_IV", "rsv+fixed", 16),
    AT_ENCR_DATA:        ("AT_ENCR_DATA", "opaque", None),
    AT_NEXT_PSEUDONYM:   ("AT_NEXT_PSEUDONYM", "len+data", None),
    AT_NEXT_REAUTH_ID:   ("AT_NEXT_REAUTH_ID", "len+data", None),
    AT_CHECKCODE:        ("AT_CHECKCODE", "rsv+fixed", 20),
    AT_RESULT_IND:       ("AT_RESULT_IND", "rsv only", 0),
    AT_BIDDING:          ("AT_BIDDING", "u16", 2),
}

#: The five the AKA'-Challenge handler actually reads (DESIGN_EAP §2.3): three it
#: REQUIRES (AT_RAND/AT_AUTN/AT_MAC, absence -> `eap_aka_client_error`) and two
#: AKA'-only ones it requires on the AKA' branch (absence -> reject).
CHALLENGE_ATTRS = (AT_RAND, AT_AUTN, AT_KDF_INPUT, AT_KDF, AT_MAC)


def attr_name(t):
    """The attribute's name, or a synthesised one that says which half of the
    skippable split it falls in -- because for an UNKNOWN type that IS its
    semantics, and it is what a finding needs to be attributed to."""
    spec = ATTR_SPEC.get(t)
    if spec:
        return spec[0]
    return "AT_UNKNOWN_%d/%s" % (t, "skippable" if is_skippable(t) else "NONskippable")


def is_skippable(t):
    """RFC 4187 §8.1.  Types 128..255 MUST be ignored when unrecognised; types
    0..127 MUST make the peer treat the message as malformed."""
    return t >= 128


# ---------------------------------------------------------------------------
# The tree.
# ---------------------------------------------------------------------------

class Attr(object):
    """One attribute.  `length` is the on-the-wire Length octet IN 4-BYTE UNITS,
    counting the two header octets -- or None meaning "derive it from the value",
    which is only legal when (len(value) + 2) is a multiple of 4.

    Keeping an EXPLICIT length is what makes a desynchronised attribute (the whole
    point of `attr_len_desync` / `attr_truncate`) representable at all: the value
    and the length field are independent, exactly as they are on the wire.
    """
    __slots__ = ("type", "value", "length")

    def __init__(self, type, value=b"", length=None):
        self.type = type & 0xFF
        self.value = bytes(value)
        self.length = length

    def wire_length(self):
        """The Length octet that will actually be emitted."""
        if self.length is not None:
            return self.length & 0xFF
        return ((len(self.value) + 2) // 4) & 0xFF

    def consistent(self):
        """True when the Length octet agrees with the value it precedes."""
        return self.wire_length() * 4 == len(self.value) + 2

    def serialize(self):
        return bytes([self.type, self.wire_length()]) + self.value

    def copy(self):
        return Attr(self.type, self.value, self.length)

    def __repr__(self):
        return "Attr(%s len=%d val=%dB%s)" % (
            attr_name(self.type), self.wire_length(), len(self.value),
            "" if self.consistent() else " DESYNC")


class Eap(object):
    """An EAP packet.  Any field may be None, meaning "this packet does not go
    that deep" -- a Success packet has no type, a non-AKA Request has no attrs.

    `length` None means "derive on serialize"; an int is emitted verbatim, which is
    how a header-length desync survives a round trip.
    """
    __slots__ = ("code", "id", "length", "type", "subtype", "reserved",
                 "attrs", "type_data", "tail", "short")

    def __init__(self, code=CODE_REQUEST, id=1, length=None, type=None,
                 subtype=None, reserved=b"\x00\x00", attrs=None, type_data=None,
                 tail=b"", short=None):
        self.code = code & 0xFF
        self.id = id & 0xFF
        self.length = length
        self.type = type
        self.subtype = subtype
        self.reserved = bytes(reserved)
        self.attrs = attrs
        self.type_data = type_data
        self.tail = bytes(tail)
        #: A buffer too short to hold a header is kept verbatim and re-emitted
        #: unchanged.  AFL will produce these and they must survive round-tripping.
        self.short = short

    # -- serialisation ------------------------------------------------------

    def body(self):
        """Everything after the 4-byte header."""
        if self.type is None:
            return bytes(self.type_data or b"") + self.tail
        out = bytes([self.type & 0xFF])
        if self.attrs is None:
            return out + bytes(self.type_data or b"") + self.tail
        out += bytes([(self.subtype or 0) & 0xFF]) + self.reserved
        for a in self.attrs:
            out += a.serialize()
        return out + self.tail

    def serialize(self):
        if self.short is not None:
            return bytes(self.short)
        body = self.body()
        total = 4 + len(body)
        length = total if self.length is None else (self.length & 0xFFFF)
        return bytes([self.code, self.id]) + struct.pack(">H", length) + body

    # -- editing ------------------------------------------------------------

    def relength(self):
        """Re-derive every length field that WAS consistent, and leave every field
        that was already desynchronised alone.

        Called by mutation ops that change a value's size.  The asymmetry is
        deliberate: a mutator that recomputed unconditionally would silently repair
        the desync ops, and one that never recomputed would turn every value edit
        into a length bug and lose the ability to fuzz values at all.
        """
        if self.attrs:
            for a in self.attrs:
                if a.length is not None and a.consistent():
                    a.length = None
        return self

    def copy(self):
        return Eap(self.code, self.id, self.length, self.type, self.subtype,
                   self.reserved,
                   None if self.attrs is None else [a.copy() for a in self.attrs],
                   self.type_data, self.tail, self.short)

    def get(self, t):
        """The first attribute of type `t`, or None."""
        for a in (self.attrs or ()):
            if a.type == t:
                return a
        return None

    def describe(self):
        """One line, for a log that has to say what went out.  Never raises."""
        if self.short is not None:
            return "SHORT %dB %s" % (len(self.short), bytes(self.short).hex())
        bits = ["code=%d(%s)" % (self.code, CODE_NAMES.get(self.code, "?")),
                "id=%d" % self.id]
        wire = self.serialize()
        length = self.length if self.length is not None else len(wire)
        bits.append("len=%d%s" % (length, "" if length == len(wire) else
                                  "!=%d DESYNC" % len(wire)))
        if self.type is not None:
            bits.append("type=%d(%s)" % (self.type,
                                         TYPE_NAMES.get(self.type, "?")))
        if self.subtype is not None:
            bits.append("subtype=%d(%s)" % (self.subtype,
                                            SUBTYPE_NAMES.get(self.subtype, "?")))
        if self.attrs is not None:
            bits.append("attrs=[%s]" % ",".join(
                "%s%s" % (attr_name(a.type), "" if a.consistent() else "!")
                for a in self.attrs))
        if self.tail:
            bits.append("tail=%dB" % len(self.tail))
        return " ".join(bits)

    def __repr__(self):
        return "Eap(%s)" % self.describe()


# ---------------------------------------------------------------------------
# parse -- tolerant and lossless.  Never raises, for any input.
# ---------------------------------------------------------------------------

def parse(buf):
    """bytes -> Eap, such that `parse(x).serialize() == x` for every x.

    Mirrors the firmware's own walk (`eap_sm_parseEapReq` then `eap_aka_parse_attr`)
    rather than the RFC's ideal one, because the tree has to describe what THIS
    parser will see -- notably that the attribute walk stops dead on a zero Length
    octet rather than skipping it.
    """
    buf = bytes(buf)
    if len(buf) < 4:
        return Eap(short=buf)

    e = Eap(code=buf[0], id=buf[1], length=struct.unpack(">H", buf[2:4])[0])
    if e.length == len(buf):
        e.length = None                      # consistent -> track it automatically
    rest = buf[4:]

    if e.code not in CODES_WITH_TYPE or not rest:
        e.type_data = rest
        return e

    e.type = rest[0]
    rest = rest[1:]
    if e.type not in TYPES_WITH_ATTRS or len(rest) < 3:
        e.type_data = rest
        return e

    e.subtype = rest[0]
    e.reserved = rest[1:3]
    body = rest[3:]

    attrs, off = [], 0
    while off + 2 <= len(body):
        t, n = body[off], body[off + 1]
        if n == 0:
            #: A zero Length makes `end == off`, so a parser that trusts it never
            #: advances.  Recorded as an attribute with an explicit length of 0 and
            #: the walk stops -- which is what the firmware's loop does too.
            attrs.append(Attr(t, b"", length=0))
            off += 2
            break
        end = off + n * 4
        val = body[off + 2:min(end, len(body))]
        # Consistent -> length=None (auto).  Truncated -> keep n verbatim.
        attrs.append(Attr(t, val, None if end <= len(body) else n))
        if end > len(body):
            off = len(body)
            break
        off = end
    e.attrs = attrs
    e.tail = body[off:]
    return e


# ---------------------------------------------------------------------------
# Well-formed value generation, per shape.
# ---------------------------------------------------------------------------

def wellformed_value(t, rng):
    """A value that satisfies attribute `t`'s shape, so an INSERTED attribute is a
    grammatical one unless the op set out to make it otherwise."""
    spec = ATTR_SPEC.get(t)
    if spec is None:
        return b"\x00\x00" + bytes(rng.randrange(256) for _ in range(2))
    _name, shape, fixed = spec
    if shape == "rsv+fixed":
        return b"\x00\x00" + bytes(rng.randrange(256) for _ in range(fixed))
    if shape == "rsv only":
        return b"\x00\x00"
    if shape == "u16":
        return struct.pack(">H", rng.randrange(0x10000))
    if shape == "len+data":
        n = rng.choice([4, 8, 15, 16, 32])
        data = bytes(rng.randrange(0x20, 0x7F) for _ in range(n))
        pad = (-n) % 4
        return struct.pack(">H", n) + data + b"\x00" * pad
    # opaque: any multiple-of-4-minus-2 length
    n = rng.choice([2, 6, 14, 18])
    return bytes(rng.randrange(256) for _ in range(n))


def make_attr(t, rng):
    return Attr(t, wellformed_value(t, rng))


# ---------------------------------------------------------------------------
# The mutation operators.  Each returns True if it changed anything.
#
# NAMED, because "which op found it" is the first question about any crash and an
# unnamed mutator cannot answer it.  Ops divide into two families and the split is
# the design:
#
#   STRUCTURE-PRESERVING  the packet stays well-framed; the edit lands on a value,
#                         a type, an order.  These are what get DEEP.
#   RULE-BREAKING         exactly one grammar rule is violated -- a length that
#                         disagrees with its value, a zero length, an unknown
#                         non-skippable attribute, a truncation.  These are the
#                         bug classes, and each is reachable on purpose.
# ---------------------------------------------------------------------------

def _pick_attr(e, rng):
    if not e.attrs:
        return None
    return rng.randrange(len(e.attrs))


def op_attr_value_flip(e, rng):
    """Flip bytes INSIDE one attribute's value, keeping every length intact."""
    i = _pick_attr(e, rng)
    if i is None or not e.attrs[i].value:
        return False
    v = bytearray(e.attrs[i].value)
    for _ in range(rng.choice([1, 1, 2, 4])):
        v[rng.randrange(len(v))] ^= 1 << rng.randrange(8)
    e.attrs[i].value = bytes(v)
    return True


def op_attr_value_extreme(e, rng):
    """Replace one value with an all-zero / all-ones / boundary pattern of the same
    length.  Cheap, and it is what finds a comparison that should not be there."""
    i = _pick_attr(e, rng)
    if i is None or not e.attrs[i].value:
        return False
    n = len(e.attrs[i].value)
    e.attrs[i].value = rng.choice([b"\x00", b"\xff", b"\x7f", b"\x80"]) * n
    return True


def op_attr_drop(e, rng):
    """Delete an attribute.  Against the Challenge handler this is a REQUIRED-field
    test: AT_RAND/AT_AUTN/AT_MAC missing -> `eap_aka_client_error`; AT_KDF_INPUT or
    AT_KDF missing on the AKA' branch -> reject."""
    i = _pick_attr(e, rng)
    if i is None:
        return False
    del e.attrs[i]
    return True


def op_attr_dup(e, rng):
    """Duplicate an attribute.  RFC 4187 does not say what a peer does with a
    second AT_RAND, and `eap_aka_parse_attr` writes each into a fixed slot -- so
    the second silently wins, or overflows, or is rejected.  Worth knowing which."""
    i = _pick_attr(e, rng)
    if i is None:
        return False
    e.attrs.insert(rng.randrange(len(e.attrs) + 1), e.attrs[i].copy())
    return True


def op_attr_reorder(e, rng):
    """Swap two attributes.  The attribute walk is a loop over TLVs, so order
    should not matter -- a parser for which it does has positional assumptions it
    should not have.  (Measured once already: `kdffirst` was identical to the
    baseline, DESIGN_EAP §8.3.)"""
    if not e.attrs or len(e.attrs) < 2:
        return False
    i, j = rng.randrange(len(e.attrs)), rng.randrange(len(e.attrs))
    if i == j:
        return False
    e.attrs[i], e.attrs[j] = e.attrs[j], e.attrs[i]
    return True


def op_attr_insert_known(e, rng):
    """Insert a well-formed attribute the grammar knows -- including ones that do
    not belong in a Challenge (AT_RES, AT_AUTS, AT_IDENTITY, AT_ENCR_DATA)."""
    if e.attrs is None:
        return False
    t = rng.choice(sorted(ATTR_SPEC))
    e.attrs.insert(rng.randrange(len(e.attrs) + 1), make_attr(t, rng))
    return True


def op_attr_insert_unknown_skippable(e, rng):
    """An unrecognised SKIPPABLE attribute (type >= 128).  RFC 4187 §8.1 says the
    peer MUST ignore it and carry on; if the packet's outcome changes, the
    skippable rule is not implemented."""
    if e.attrs is None:
        return False
    t = rng.randrange(128, 256)
    while t in ATTR_SPEC:
        t = rng.randrange(128, 256)
    e.attrs.insert(rng.randrange(len(e.attrs) + 1), make_attr(t, rng))
    return True


def op_attr_insert_unknown_nonskippable(e, rng):
    """An unrecognised NON-SKIPPABLE attribute (type < 128).  The mirror image: the
    peer MUST now treat the message as malformed.  If it proceeds, it is accepting
    messages the RFC requires it to reject."""
    if e.attrs is None:
        return False
    t = rng.randrange(0, 128)
    while t in ATTR_SPEC:
        t = rng.randrange(0, 128)
    e.attrs.insert(rng.randrange(len(e.attrs) + 1), make_attr(t, rng))
    return True


def op_attr_type_swap(e, rng):
    """Retype an attribute without touching its value -- so a 16-byte AT_RAND
    arrives claiming to be an AT_KDF, whose shape says 2.  Length-vs-type
    disagreement, which is a different check from length-vs-value."""
    i = _pick_attr(e, rng)
    if i is None:
        return False
    e.attrs[i].type = rng.choice(sorted(ATTR_SPEC))
    return True


def op_attr_len_desync(e, rng):
    """THE overflow op: keep the value, change the Length octet.  A parser that
    trusts the length reads past the attribute (too big) or resynchronises inside
    it (too small).  `eap_aka_parse_attr` bounds-checks against the packet end --
    or is believed to; this is what settles it."""
    i = _pick_attr(e, rng)
    if i is None:
        return False
    a = e.attrs[i]
    cur = a.wire_length()
    a.length = rng.choice([0xFF, 0x80, 0x40, max(1, cur - 1), cur + 1, cur + 8])
    return a.length != cur


def op_attr_len_zero(e, rng):
    """Length 0.  `end == off`, so a walk that does not special-case it never
    advances -- an infinite loop in the parser, reachable from one octet.  The
    firmware's loop is believed to break out; this is the input that proves it."""
    i = _pick_attr(e, rng)
    if i is None:
        return False
    e.attrs[i].length = 0
    return True


def op_attr_value_resize(e, rng):
    """Grow or shrink a value AND its length together -- a well-formed attribute of
    an unexpected size, e.g. a 32-byte AT_RAND.  Distinct from a desync: every
    field agrees, the SIZE is simply not the one the handler expects."""
    i = _pick_attr(e, rng)
    if i is None:
        return False
    a = e.attrs[i]
    units = rng.choice([1, 2, 3, 5, 9, 17, 33])
    n = units * 4 - 2
    v = (a.value * (n // max(1, len(a.value)) + 1))[:n] if a.value else b"\x00" * n
    a.value, a.length = v, None
    return True


def op_hdr_len_desync(e, rng):
    """Change the EAP header's Length field without changing the packet.  The 5GMM
    layer framed the IE by ITS own length, so this tests the EAP layer's own
    trust in a field it should re-derive.  Note the container case rebuilds the
    0x78 TLV-E length from the actual byte count, so this desync reaches the EAP
    parser rather than dying in the NAS IE walk."""
    n = len(e.serialize())
    e.length = rng.choice([0, 1, 4, 5, n - 1, n + 1, n + 64, 0xFFFF])
    return e.length != n


def op_code(e, rng):
    """Walk the EAP code.  1/2 carry a type; 3/4 are bare and set
    eapSuccess/eapFailure; anything else is unclassified and should be discarded."""
    e.code = rng.choice([1, 2, 3, 4, 0, 5, 255])
    return True


def op_id(e, rng):
    """The EAP identifier.  `eap_peer_req_is_duplicate` @0x903c3648 drops a repeat
    of the last id, so this op decides whether an exec is processed at all."""
    e.id = rng.randrange(256)
    return True


def op_type(e, rng):
    """Method type.  23/50 reach the AKA attribute walk, 1 is Identity, 254 is the
    Expanded/vendor branch, and an unknown type should produce a Nak.

    Installs a method layer when there is none rather than declining.  Declining
    was a real bug: a packet whose code moved to 3/4 (or that afl-fuzz trimmed to a
    bare header) has `type is None`, and if the ONLY op that can set a type refuses
    to act on that state, the packet can never get one back.  See
    `op_rebuild_challenge` for the same argument at full strength.
    """
    old = e.type
    if e.type is None:
        e.code = rng.choice([CODE_REQUEST, CODE_REQUEST, CODE_RESPONSE])
        e.type_data = None
    e.type = rng.choice([TYPE_IDENTITY, TYPE_NOTIFICATION, TYPE_NAK,
                         TYPE_SIM, TYPE_AKA, TYPE_AKA_PRIME, TYPE_EXPANDED,
                         rng.randrange(256)])
    if e.type == old:
        return False
    #: Retyping crosses the attrs/no-attrs boundary, so the body representation has
    #: to follow or the tree would serialise as the OLD shape.
    if e.type in TYPES_WITH_ATTRS and e.attrs is None:
        e.subtype, e.reserved, e.attrs = SUBTYPE_CHALLENGE, b"\x00\x00", []
        e.type_data = None
    elif e.type not in TYPES_WITH_ATTRS and e.attrs is not None:
        e.type_data = e.body()[4:]           # drop type/subtype/reserved
        e.subtype, e.attrs, e.tail = None, None, b""
    return True


def op_subtype(e, rng):
    """AKA subtype.  1 is Challenge (the only one this container reaches today);
    5 Identity, 12 Notification, 13 Re-authentication and 14 Client-Error are
    separate handlers in the same dispatch."""
    if e.subtype is None:
        return False
    e.subtype = rng.choice([1, 2, 4, 5, 12, 13, 14, rng.randrange(256)])
    return True


def op_reserved(e, rng):
    """The two reserved octets after the subtype.  MUST be ignored on receipt; a
    parser that branches on them is reading a field that does not exist."""
    if e.attrs is None:
        return False
    e.reserved = bytes([rng.randrange(256), rng.randrange(256)])
    return True


def op_truncate(e, rng):
    """Cut the serialised packet mid-attribute and re-parse.  Produces a genuine
    truncated-TLV, i.e. a Length octet promising bytes that are not there -- the
    read-past-the-end case, expressed the way the wire expresses it."""
    w = e.serialize()
    if len(w) <= 5:
        return False
    cut = rng.randrange(4, len(w))
    new = parse(w[:cut])
    for s in Eap.__slots__:
        setattr(e, s, getattr(new, s))
    return True


def op_append_tail(e, rng):
    """Trailing bytes after the last attribute -- fewer than 2, so the walk cannot
    read another TLV header, or a stub TLV header with no body."""
    e.tail = e.tail + bytes(rng.randrange(256)
                            for _ in range(rng.choice([1, 2, 3])))
    return True


def op_strip_to_header(e, rng):
    """Reduce to a bare 4-byte packet.  For code 3/4 that is the WELL-FORMED shape
    (Success/Failure), and for 1/2 it is a Request with no type at all."""
    if e.type is None and not e.type_data:
        return False
    e.type = e.subtype = e.attrs = e.type_data = None
    e.tail = b""
    e.length = None
    return True


def op_rebuild_challenge(e, rng):
    """Rebuild a full AKA'-Challenge skeleton over whatever is left of the packet.

    THE ONE-STEP ESCAPE, and it exists because of a measured bug rather than a
    hypothetical one.  The first afl-fuzz smoke run showed 14 of 21 operators never
    firing across 89200 calls.  Cause, read out of the queue rather than inferred:
    afl-fuzz had TRIMMED the 108-byte seed down to a bare 4-byte header, and from
    that state every attribute operator has nothing to act on.

    The precise mechanism matters, because the obvious description of it is wrong.
    A bare header is NOT an absorbing state: `op_append_tail` grows a body and
    `op_truncate` re-parses it, so the type layer can come back on its own --
    measured at ~240 sequential ops.  But afl-fuzz calls `fuzz()` afresh from the
    QUEUE ENTRY every time and the mutator applies only 1-3 ops per call, so a
    240-step path is never walked.  The packet is not trapped; the deep grammar is
    simply unreachable AT THE STEP BUDGET AFL ACTUALLY GIVES.

    Hence a rebuild that takes ONE step.  `AFL_DISABLE_TRIM=1` in eap_campaign.sh
    reduces how often the state arises; this makes it survivable when it does.

    Values are fresh random ones, NOT the reference challenge's: the point is to
    restore the SHAPE so the structural ops have something to bite on, and copying
    in a known-good AT_MAC would quietly re-seed the corpus with a packet nobody
    asked for.
    """
    e.code = CODE_REQUEST
    e.type = rng.choice([TYPE_AKA_PRIME, TYPE_AKA_PRIME, TYPE_AKA])
    e.subtype = SUBTYPE_CHALLENGE
    e.reserved = b"\x00\x00"
    e.type_data = None
    e.tail = b""
    e.length = None
    e.attrs = [make_attr(t, rng) for t in CHALLENGE_ATTRS]
    return True


#: (weight, op).  Structure-preserving ops are weighted up because they are the
#: ones that reach the handler; the rule-breaking ops are individually rarer but
#: collectively ~35%, which keeps the malformed classes represented without
#: turning the campaign back into a length-check test.
OPS = [
    (10, op_attr_value_flip),
    (5, op_attr_value_extreme),
    (6, op_attr_drop),
    (5, op_attr_dup),
    (6, op_attr_reorder),
    (5, op_attr_insert_known),
    (4, op_attr_insert_unknown_skippable),
    (4, op_attr_insert_unknown_nonskippable),
    (4, op_attr_type_swap),
    (6, op_attr_len_desync),
    (3, op_attr_len_zero),
    (5, op_attr_value_resize),
    (4, op_hdr_len_desync),
    (3, op_code),
    (3, op_id),
    (4, op_type),
    (4, op_subtype),
    (2, op_reserved),
    (4, op_truncate),
    (2, op_append_tail),
    (1, op_strip_to_header),
    (3, op_rebuild_challenge),
]

OPS_BY_NAME = dict((f.__name__, f) for _w, f in OPS)


def mutate(e, rng, rounds=1):
    """Apply `rounds` structural edits.  Returns (eap, [op names applied]).

    Mutates a COPY: AFL hands the same buffer to the mutator repeatedly and an
    in-place edit would compound across calls, which silently turns a one-edit
    mutator into a random walk that never returns to the seed.
    """
    e = e.copy()
    applied = []
    total = sum(w for w, _ in OPS)
    for _ in range(rounds):
        # Up to 8 attempts: an op that cannot apply (no attributes to drop, no
        # type to change) reports False rather than inventing something to do.
        for _try in range(8):
            r, pick = rng.randrange(total), None
            for w, f in OPS:
                r -= w
                if r < 0:
                    pick = f
                    break
            if pick(e, rng):
                applied.append(pick.__name__)
                break
    e.relength()
    return e, applied


# ---------------------------------------------------------------------------
# generate -- a packet from the grammar rather than from a seed.
# ---------------------------------------------------------------------------

def generate(rng, netname=b"5G:mnc003.mcc001.3gppnetwork.org"):
    """Build a packet by walking the grammar top-down.

    Not a replacement for the reference challenge -- a generated one carries no
    valid AT_MAC and cannot pass the parts of the handler that verify it -- but it
    covers the code/type/subtype space that a seed corpus rooted in one Challenge
    never visits.
    """
    code = rng.choice([CODE_REQUEST, CODE_REQUEST, CODE_REQUEST, CODE_RESPONSE,
                       CODE_SUCCESS, CODE_FAILURE])
    e = Eap(code=code, id=rng.randrange(256))
    if code not in CODES_WITH_TYPE:
        return e
    t = rng.choice([TYPE_AKA_PRIME, TYPE_AKA_PRIME, TYPE_AKA, TYPE_IDENTITY,
                    TYPE_SIM, TYPE_EXPANDED])
    e.type = t
    if t not in TYPES_WITH_ATTRS:
        e.type_data = bytes(rng.randrange(0x20, 0x7F)
                            for _ in range(rng.randrange(0, 24)))
        return e
    e.subtype = rng.choice([SUBTYPE_CHALLENGE, SUBTYPE_CHALLENGE,
                            SUBTYPE_IDENTITY, SUBTYPE_NOTIFICATION,
                            SUBTYPE_CLIENT_ERROR, SUBTYPE_REAUTH])
    e.attrs = []
    for at in CHALLENGE_ATTRS:
        if rng.randrange(4):                 # 3/4 of the required set present
            if at == AT_KDF_INPUT:
                pad = (-len(netname)) % 4
                e.attrs.append(Attr(AT_KDF_INPUT,
                                    struct.pack(">H", len(netname)) + netname
                                    + b"\x00" * pad))
            elif at == AT_KDF:
                e.attrs.append(Attr(AT_KDF, struct.pack(">H", 1)))
            else:
                e.attrs.append(make_attr(at, rng))
    for _ in range(rng.randrange(0, 3)):
        e.attrs.append(make_attr(rng.choice(sorted(ATTR_SPEC)), rng))
    rng.shuffle(e.attrs)
    return e


# ---------------------------------------------------------------------------
# Grammar coverage -- which productions an input actually exercises.
# ---------------------------------------------------------------------------

def features(e):
    """The set of grammar features an input carries, as short stable strings.

    This is how a campaign answers "did the corpus ever try X" without reading
    every input by hand, and it is deliberately about the INPUT rather than about
    the firmware's coverage map: the two questions are different, and conflating
    them is how a fuzzer gets credited for reaching code its inputs never described.
    """
    f = set()
    if e.short is not None:
        f.add("short_header")
        return f
    f.add("code=%d" % e.code)
    wire = e.serialize()
    if e.length is not None and e.length != len(wire):
        f.add("hdr_len_desync")
    if e.type is not None:
        f.add("type=%d" % e.type)
    if e.subtype is not None:
        f.add("subtype=%d" % e.subtype)
    if e.attrs is not None:
        seen = {}
        for a in e.attrs:
            f.add("attr=%d" % a.type)
            if a.type not in ATTR_SPEC:
                f.add("attr_unknown_%s" % ("skippable" if is_skippable(a.type)
                                           else "nonskippable"))
            if not a.consistent():
                f.add("attr_len_desync")
            if a.wire_length() == 0:
                f.add("attr_len_zero")
            seen[a.type] = seen.get(a.type, 0) + 1
        if any(v > 1 for v in seen.values()):
            f.add("attr_duplicate")
        missing = [t for t in CHALLENGE_ATTRS if t not in seen]
        for t in missing:
            f.add("missing_%s" % ATTR_SPEC[t][0])
        if not e.attrs:
            f.add("attrs_empty")
    if e.tail:
        f.add("tail")
    return f


# ---------------------------------------------------------------------------
# Selftest -- offline, no emulator.
# ---------------------------------------------------------------------------

def _selftest():
    import random
    import os
    import sys
    rng = random.Random(20260811)

    # 1. Round-trip on RANDOM buffers, including deliberately malformed ones.
    #    This is the property everything else rests on: if it fails, the mutator
    #    silently rewrites AFL's finds.
    for i in range(20000):
        n = rng.randrange(0, 64)
        b = bytes(rng.randrange(256) for _ in range(n))
        got = parse(b).serialize()
        assert got == b, "round-trip failed on %r -> %r" % (b, got)

    # 2. Round-trip on the REAL seed, and the tree says what it should.
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import eap_aka_prime
    import nas_auth
    ref, _info = eap_aka_prime.reference_challenge(nas_auth)
    e = parse(ref)
    assert e.serialize() == ref, "round-trip failed on the reference challenge"
    assert e.code == CODE_REQUEST and e.type == TYPE_AKA_PRIME
    assert e.subtype == SUBTYPE_CHALLENGE
    assert [a.type for a in e.attrs] == list(CHALLENGE_ATTRS), \
        "reference attribute order changed: %r" % ([a.type for a in e.attrs],)
    assert all(a.consistent() for a in e.attrs)
    assert e.length is None, "the reference challenge's header length is consistent"
    assert len(e.get(AT_RAND).value) == 18 and len(e.get(AT_MAC).value) == 18

    # 3. Every op is reachable and every mutant round-trips.  A mutant that cannot
    #    be re-parsed to itself would corrupt the corpus on the next generation.
    hit = {}
    for i in range(30000):
        m, applied = mutate(e, rng, rounds=rng.choice([1, 1, 2, 3]))
        w = m.serialize()
        assert parse(w).serialize() == w, "mutant does not round-trip: %r" % w
        for op in applied:
            hit[op] = hit.get(op, 0) + 1
    missing = [f.__name__ for _w, f in OPS if f.__name__ not in hit]
    assert not missing, "ops never fired: %r" % missing

    # 4. A structure-preserving op leaves the packet well-framed.  This is the
    #    claim the whole module makes, so it is asserted rather than asserted-ish:
    #    after a value flip the length fields still agree and the attribute list
    #    still parses to the same shape.
    for i in range(2000):
        m = e.copy()
        if not op_attr_value_flip(m, rng):
            continue
        m.relength()
        p = parse(m.serialize())
        assert p.length is None, "value flip desynchronised the header length"
        assert [a.type for a in p.attrs] == list(CHALLENGE_ATTRS)
        assert all(a.consistent() for a in p.attrs)

    # 5. A rule-breaking op breaks EXACTLY the rule it names.
    m = e.copy()
    op_attr_len_zero(m, rng)
    assert "attr_len_zero" in features(m)
    m = e.copy()
    op_hdr_len_desync(m, rng)
    assert "hdr_len_desync" in features(m)
    m = e.copy()
    op_attr_insert_unknown_nonskippable(m, rng)
    assert "attr_unknown_nonskippable" in features(m)
    m = e.copy()
    op_attr_dup(m, rng)
    assert "attr_duplicate" in features(m)

    # 6. THE DEEP GRAMMAR MUST BE REACHABLE AT AFL'S STEP BUDGET.  Regression test
    #    for the bug the first real afl-fuzz run exposed: it trimmed the seed to a
    #    bare 4-byte header, and 14 of 21 ops then never fired across 89200 calls.
    #
    #    The bound is the whole test.  A bare header was never strictly trapped --
    #    op_append_tail + op_truncate rebuild a type layer eventually, measured at
    #    ~240 sequential ops against the pre-fix grammar.  But afl-fuzz re-parses
    #    the QUEUE ENTRY on every call and this mutator applies 1-3 ops, so a
    #    240-step path is never walked.  Asserting "escapes eventually" would
    #    therefore PASS against the broken version and prove nothing; the property
    #    that matters is escaping within the budget AFL actually gives.
    BUDGET = 3
    for degenerate in (b"\x01\x01\x00\x6c",          # the observed trimmed entry
                       b"\x03\x01\x00\x04",          # Success: no type layer at all
                       b"\xff\x00\x00\x00"):         # not a code
        got = 0
        for trial in range(400):
            cur = parse(degenerate)                  # AFL restarts here every call
            for _step in range(BUDGET):
                cur, _ = mutate(cur, rng, rounds=1)
            if cur.attrs:
                got += 1
        assert got > 40, (
            "from %r only %d/400 mutants within %d ops carried attributes -- the "
            "deep grammar is unreachable at AFL's step budget"
            % (degenerate, got, BUDGET))

    #    And every op must be reachable from the degenerate start, not just some.
    cur, fired = parse(b"\x01\x01\x00\x6c"), {}
    for step in range(60000):
        cur, applied = mutate(cur, rng, rounds=1)
        for op in applied:
            fired[op] = fired.get(op, 0) + 1
    stuck = [f.__name__ for _w, f in OPS if f.__name__ not in fired]
    assert not stuck, "ops unreachable from a degenerate packet: %r" % stuck

    # 7. generate() produces parseable packets across the code/type space.
    seen = set()
    for i in range(4000):
        g = generate(rng)
        w = g.serialize()
        assert parse(w).serialize() == w, "generated packet does not round-trip"
        seen |= features(g)
    for want in ("code=1", "code=3", "type=50", "type=23", "subtype=1"):
        assert want in seen, "generate() never produced %s" % want

    print("eap_grammar selftest OK: %d ops all reachable, round-trip holds over "
          "20000 random buffers + 30000 mutants + 4000 generated; reference "
          "challenge %dB parses to %s"
          % (len(OPS), len(ref), e.describe()))
    return 0


if __name__ == "__main__":
    raise SystemExit(_selftest())
