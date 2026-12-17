# `ccch-extskip` - crash reproduced OTA, root cause NOT attributable

**Status:** deliberately NOT counted as a finding. The crash is real and reproducible; what
is missing is evidence that it is a *distinct* defect from
[finding 01](01_bitreader_oob_FUN_901b968c.md).

## What IS established

| | |
|---|---|
| payload | `2000220004c00000000000` - **11 bytes** |
| key required | **none** - replaces Msg4 on DL-CCCH, before any security context |
| delivery | proven every run: `*** DL-CCCH INJECTION FIRED *** replaced 302 bytes with 11 crafted` |
| result | **4 of 4** modem kills: AT silent within 15 s, slog truncated ~22k lines vs ~625k for a clean attach, DUT dead |

Fault registers, captured on the 4th attempt (the first three killed the CP without
flushing an assert):

```
[ASSERT] TXAS_SystemAssert Modem Assert: NRRC Task  PS CP assert in file
         chip_drv/chip_module/misc/cp/threadx_assert.c line 7365 exp=Abort exception handler !
[ASSERT] Data Abort Exception on core: 0
[ASSERT] r4 = 0xb09f4def ... lr = 0x901b96bf  pc = 0x901b96c6
```

Evidence: `evidence/ccch-extskip_crash_registers.txt`.

## Why it is NOT counted

Finding 01 (`ccch-oob`) faults at **exactly the same place**:

| | finding 01 | ccch-extskip |
|---|---|---|
| `pc` | `0x901b96c6` | `0x901b96c6` |
| `lr` | `0x901b96bf` | `0x901b96bf` |
| `r4` | `0xb0a126e4` = real +0x20000000 | `0xb09f4def` = real +0x20000000 |

The vector's own documentation says the root cause is `FUN_901b9bb8`, the UPER open-type
skip - verified by disassembly to be exactly as described, 30 bytes, no bound check:

```
0x901b9bb8  ldr   r3,[r0,#4]
0x901b9bba  and   r2,r3,#7
0x901b9bbe  add   r2,r1              ; r1 = nbits, SIGNED at the call site
0x901b9bc6  add.w r1,r1,r2,lsr #3    ; ctx[0] += uVar1 >> 3   (LOGICAL shift)
0x901b9bce  sub.w r1,r1,r2,lsr #3
```

A negative `nbits` becomes an advance of ~`0x1FFFFFFF` - but the FAULT still lands in
`FUN_901b968c`, finding 01's reader. And the `+0x20000000` cursor signature does not
discriminate either, because ~`0x1FFFFFFF` IS what the negative skip produces. So on the
available evidence this may equally be a second delivery path into an already-confirmed
vulnerability.

Per craft.py: *"the faulting pc CANNOT distinguish this from bcch-oob; the SKIP-NEGATIVE
probe marker is what identifies it."*

## The probe attempt, and why it failed (NOT the target's fault)

A `ctx`-mode registry probe was written for `0x901b9bba` - the correct hook site by the
operator rule: the function has no prologue (entry is a 2-byte `ldr`), so this is the first
4-byte non-PC-relative instruction, and no `push` site is touched. It counts negative
`nbits` into scratch, deref-free and printk-free (the site is hot; printk there is the known
OTA killer).

It never produced a reading, and the cause was the BUILD ENVIRONMENT, not the hook:

1. First worktree was cut from the default branch, whose `patch.py` has **no registry
   support at all** - the probe was silently never applied.
2. Scratch was first pointed at `0x90739000` (copied from `atline_probe.c`, whose own header
   records a version of it hanging the baseband) instead of the validated `0x90738100`.
3. The runner accepted a transient `AT=ERROR: 4` as "healthy" and drove CFUN + the gNB into
   a still-booting CP.
4. **The decisive one:** a control with **all probes disabled**, plain attach, no injection
   still killed the CP at t=15 s. So the instrumented image built from `robot` HEAD does not
   survive an attach *at all* - the probe was never the variable. The campaign's known-good
   image (`dd0215b9`, built 2026-08-13 from the main checkout's working tree) does survive;
   rebuilding the same tree now yields `513815e8`, which does not. That drift is unresolved.

Two earlier claims in this campaign that the hook site was "too hot to instrument" were
**wrong** and are retracted: the no-probe control disproves them.

## What to do next

- Resolve the build drift first: establish why `/mnt/overwrite-module` no longer reproduces
  `dd0215b9`, or build from the stripped tree the comment in `patch.py:214` points at
  (*"/mnt/quectel stripped tree (these OFF) is what actually attaches"*). **Validate any
  instrumented image with a no-injection control attach BEFORE using it to judge a vector.**
- Then either re-run the `0x901b9bba` probe, or hook the CALLER in
  `nrrc_parse_cellGroupConfig` where `declared_octets*8 - consumed_bits` is computed - colder,
  and it observes the negative value at its source rather than in the shared skip routine.
  Finding that call site is a Ghidra RE task.

Until then: a reproduced, no-key, 11-byte remote modem kill whose root cause is not
independently established.
