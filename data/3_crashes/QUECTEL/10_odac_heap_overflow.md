# 10 - Operator-defined access category heap overflow (`ngmm_odac_defs_per_plmn_struct_unpack`)

**Class:** HEAP OVERFLOW with attacker-chosen content - caught by the firmware's own
adjacent-write detector
**Key required:** NAS security context **Payload:** 222 B + 30 B + 222 B, three messages
**Vector:** `nasprot-odac-crash` (`kind=nas-seq`) **Reproduced OTA:** yes - **2 of 2 runs**,
identical assert both times. Worth the repeat for this one specifically: the fault depends
on heap SHAPING rather than being carried in a single payload, so a single hit would be
weaker evidence than it is for the payload-carried vectors.

The most serious finding of the campaign by class: not a length guard firing, but 177
octets of attacker-chosen data written past the end of a heap block and into the next one.

## What it is

The operator-defined-access-category parser at `0x902e9242` takes its trip counts **straight
from the message** - three counted loops with no bound - and strides into a fixed
`malloc_block_mem(0, 0x70c)` block. A 285-octet CONFIGURATION UPDATE COMMAND writes 177
octets from `block+0x70c` onward: over the allocator's four `0xf2` guard octets and 173
octets into the next block. One octet of difference from the control turns 0 out-of-bounds
stores into 1.

(That `0xf2` is the allocator's guard octet, which also explains the `0xf2f2f2f2` pointer in
`nasprot-cagpoison`.)

## Why it needs THREE messages

`nasprot-odac` alone writes out of bounds but does **not** fault, and the reason is measured:
forward of the block is `f2f2f2f2 00000000 ...`, i.e. the guard octets and then FREE HEAP -
nothing live to corrupt however far the write reaches. This vector shapes the heap first:

```
msg0 (222 B)  a definition that ALLOCATES HIGH
msg1 ( 30 B)  a plain one that FREES it
msg2 (222 B)  the same definition again, REUSING THE HOLE
```

`msg0` and `msg2` are **byte-identical** - the shaping is entirely in the ordering. After
the free/reuse the overflow has a LIVE block in front of it instead of free heap, so the
corruption is noticed. They must arrive consecutively in one session.

## Observed over the air

```
NGMM: ngmm_odac_defs_per_plmn_struct_unpack() called
NGMM: ngmm_write_odac_defs_nv() called
NGMM: ngmm_update_odac_info() called
NGMM: ngmm_delet_odac_info_for_cur_plmn() called
[ASSERT] TXAS_SystemAssert Modem Assert: MM Task  PS CP assert in file
         PS/sdi/osa/common/src/osa_buff_mngr_common.c line 75
         exp=kal buffer header is overwritten
[ASSERT] Modem Assert Exception on core: 0
```

The target function is named in the log immediately before the fault, and the assert is the
documented `SYS_FATAL("kal buffer header is overwritten")` - the allocator discovering that
the block header in front of it was destroyed. DUT dead: `AT+CPIN?` and `AT+C5GREG?` both
silent. Evidence: `evidence/nasprot-odac-crash_kal_buffer_header_overwritten.txt`.

## Delivery - required extending QCORE

A gNB cannot carry these: they are protected NAS and it holds no NAS keys. And qcore sends
exactly **one** Configuration Update Command per attach, while the other two protected DL
NAS slots are unusable - replacing the Security Mode Command or the Registration Accept
kills the registration this vector needs to have completed. So two capabilities were added
(both in `patches/10`, both inert unless set):

```
QCORE_NAS_INJECT_REPEAT=3     perform_configuration_update sends the command n times
QCORE_NAS_INJECT_HEX2/_HEX3   further messages, served on successive protected DL NAS sends
```

Run:

```
QCORE_NAS_INJECT=1
QCORE_NAS_INJECT_SKIP=2          # let #0 SMC and #1 Registration Accept through
QCORE_NAS_INJECT_HEX=<msg0>
QCORE_NAS_INJECT_HEX2=<msg1>
QCORE_NAS_INJECT_HEX3=<msg0>     # identical to msg0
QCORE_NAS_INJECT_REPEAT=3
```

Delivery confirmed in the log before interpreting the crash:

```
NAS DL #0  msg_type=0x5d  (Security Mode Command)  -> passed through
NAS DL #1  msg_type=0x42  (Registration Accept)    -> passed through
*** NAS SEQ *** ConfigurationUpdateCommand 1/3 -> NAS DL #2 -> serving message 1/3
*** NAS SEQ *** ConfigurationUpdateCommand 2/3 -> NAS DL #3 -> serving message 2/3
*** NAS SEQ *** ConfigurationUpdateCommand 3/3 -> NAS DL #4 -> serving message 3/3
```

No cipher-key transform is needed here, unlike [finding 04](04_cagfree_ngmm_cag_info_dealloc.md):
all three payloads are already plain `7e0054...` Configuration Update Commands, injected as
inner plaintext with the MAC computed over them.

## Reachability and impact

Needs a NAS security context, so it is not pre-authentication - but within that, this is
attacker-controlled data written past a heap block, not merely a detected inconsistency.
The firmware's guard turns it into a crash here; what it demonstrates is that the write
itself is attacker-chosen in both length and content.

This is also why 379k execs of grammar fuzzing scored nothing on it: without the heap
shaping there is no crash to select on.
