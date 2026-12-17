# 12 - Out-of-bounds heap READ in the Extended Emergency Number List handler

**Class:** out-of-bounds heap read, attacker-chosen length - fatal above the block boundary,
**silently disclosed below it**
**Site:** `mm_set_regn_stat_ext_ecc_info` @ `0x8f9595e6`, the copy at `0x8f959744`
**Detector when fatal:** `osa_threadx_buff_mgr.c:1035` (generic, see below)
**IE:** `0x7A` Extended emergency number list, TS 24.501 §9.11.3.26A, in REGISTRATION ACCEPT
**Source:** `bughunt_2026_08_14_seeds/` on `qemu-quectel-rehost@origin/somefuzz` (5 seeds)
**Reproduced OTA:** yes - 4 of 4 armed runs, 3 seeds (the DoS; the leak has not been run OTA)

> **Threat model, stated first because it bounds everything below.** IE `0x7A` is downlink-only
> in a REGISTRATION ACCEPT, which the UE processes only **after** the NAS security mode
> procedure completes - measured: dropping the AuthenticationRequest or the SecurityModeCommand
> makes the crash vanish. This therefore requires a **rogue, compromised, or MITM'd core network
> holding a valid NAS security context** - an operator-position adversary or leaked/derived
> K_AMF. It is **not** reachable from a bare fake base station with no key material, which places
> it below the pre-authentication bugs in this set.

## Root cause

The **"Length of sub-services field"** octet inside each *emergency number information* entry is
validated only against the **destination** field size, never against the octets actually
remaining in the received IE. At `0x8f959726`-`0x8f959744`:

```c
bVar1 = *(byte *)(buf + iVar4);                    // sub-services LENGTH, from the received IE
uVar6 = bVar1;
if ((uVar6 != 0) && (uVar6 < 0x82)) {              // ONLY checked against the DESTINATION size
    memset(iVar7 + 0xd, 0xff, 0x81);
    osa_mem_cpy(iVar7 + 0xd, buf + iVar9, uVar6, …);   // reads uVar6 bytes from the IE block
}
uVar6 = iVar9 + uVar6;
…
if (*(byte *)(ctx + 0x48da) <= uVar6) break;       // the "does it fit in the received IE?" test
                                                   // - runs AFTER the copy, for the next entry
```

The **digits** length two lines earlier *is* correctly validated against the received length
(`0x8f959764`-`0x8f95976e`). That asymmetry is the whole defect.

Note the controlling field is **not** the IE length. Declare a sub-services length larger than
the octets supplied:

```
7a 00 05   57   01 38   36   00
                        ^^   ^^ only one octet of sub-services actually present
                        sub-services length = 0x36 = 54
```

## Minimal crashing input - 13 octets

`0x7A` is **necessary and sufficient**; every other IE is irrelevant. Dropping `0x77`/`0x54`/
`0x15`/`0x21`/`0x50` individually still crashes; dropping `0x7a`, or `7a 00 00`, goes clean;
`0x7a` alone crashes.

```
7e 00 42   01 01   7a 00 05   57 01 38 36 00
```

**RINMR is not required.** Deleting `36 01 02` from the SecurityModeCommand entirely still
crashes, as does clearing the bit. What is required is only that registration completes.

## Measured numbers at the fault

| quantity | value |
|---|---|
| `osa_mem_cpy` src / dst | `0x90a12ddf` / `0x90bc2b13` (dst **in bounds**, offset `0x137` of a `0x10a0` block) |
| size requested | `0x36` = 54 (== the input byte) |
| source block base / payload / end | `0x90a12dd8` / `0x10` = **16** / `0x90a12de8` |
| offset of src in block | **7** (this is the `r3=0x00000007` in the campaign crash records) |
| bytes available | **9** → **45-byte over-read** |
| pool metadata | **intact** - magic `"BLOC"`, self-consistent |

The guard fires on the **source** check (`FUN_8ffc5c50(src,size)`, called first), not the
destination.

## The two outcomes

### Fatal - `L > available`

Deterministic remote modem kill. Confirmed on both hosts and OTA 4/4. The campaign's own seeds
all satisfy this trivially.

### Silent - `L <= available`: up to **47 bytes** of adjacent heap disclosed, no assert

No assert, `status 0`, and the out-of-bounds bytes are copied into the registration-status
indication. Leaked content observed includes allocator poison (`f2f2f2f2`) **and live heap
words** (`bf00 2180`, `03000000 0f000000 02000000`).

The leak is capped by the **allocator's rounding slack**, not by the length field. Measured
identity:

```
N         = IE content length − 1        (what mm_update_ext_ecc_numbers requests)
payload   = smallest pool payload >= N+4 (buf sits at blockbase+4)
src       = blockbase + 7
available = payload − 7
assert   iff  L > available
OOB bytes = L − P                        (P = sub-services octets genuinely supplied)
```

so `max_silent_leak(pool k) = payload_k − payload_{k−1} − 1` - the **pool gap**.

| P | L | assert? | supplied | **OOB bytes** |
|---|---|---|---|---|
| 1 | 9 | no | 1 | 8 |
| 10 | 33 | no | 10 | 23 |
| 34 | 60 | no | 34 | 26 |
| 70 | 105 | no | 70 | 35 |
| **62** | **109** | **no** | **62** | **47** ← maximum |
| 62 | 110 | ASSERT | - | - |

**The leak shrinks as you pad**, 1:1 within a pool (P=10→23, P=20→13; P=62→47, P=64→45,
P=70→35). It only jumps when `N` crosses into the next pool. 47 is the global maximum: above
payload 116 the firmware's own `< 0x82` check binds, giving `L − P <= 129 − 110 = 19`.
Caveat: four pool sizes were exercised (16/40/68/116); an unexercised pool between 68 and 116
would *reduce* 47, never raise it.

**An earlier inferred figure of 120 bytes was wrong.** It assumed `L=129` could be declared
while keeping only 9 bytes available; it cannot - any `L` past the block end trips the guard.

## Threshold rule, generalised

`assert iff src + L passes the end of the source pool block` - four independent geometries,
each boundary sharp to one byte, `last_clean = payload − 7` exactly:

| payload | available | last clean L | first asserting L |
|---|---|---|---|
| 16 | 9 | 9 | 10 |
| 40 | 33 | 33 | 34 |
| 68 | 61 | 61 | 62 |
| 116 | 109 | 109 | 110 |

The original 9/10 boundary was not a coincidence.

## Why the "mid-block hook readings are provisional" caveat does not apply here

[`EXPLOITABILITY.md`](EXPLOITABILITY.md) flags register snapshots taken at non-function-boundary
PCs as provisional, after finding 10's ODAC loop produced a reading that cannot be reconciled
with the code. Several readings above are mid-block (`0x8fab82fc`, `0x8fab8316`, `0x8f959744`,
`0x8f959748`), so that caveat has to be answered rather than assumed away.

**It does not weaken any number here, because the load-bearing results are not register reads.**

* **The threshold table above is pure black box.** It comes from 40-odd runs that changed one
  input octet and recorded only the process exit status - no hook, no instrumentation, nothing
  sampled. It independently reproduces `available = payload − 7` for four different allocations.
* **The geometry hook predicted those boundaries before they were measured.** The mid-block
  `geom` reading (payload `0x10`, base `0x90a12dd8`, offset 7) implies a 9/10 boundary; the
  black-box sweep then found exactly 9/10. A mis-sampled register cannot predict four
  independent black-box boundaries it never saw.
* **The offset agrees with a boundary-hook reading.** `r3 = 7` at the mid-block `geom` hook is
  the same `r3 = 7` recorded at the `ASSERT_FAILURE` entry hook - a function boundary, which
  `EXPLOITABILITY.md` accepts as reliable - and the same value in the original campaign crash
  records, which predate this instrumentation entirely.
* **The leak sizes are memory dumps, not registers.** The OOB byte counts (8, 23, 26, 35, 45,
  47) are read out of the destination buffer and out of the L4 message, and each equals `L − P`
  computed from the input alone.

Mechanically this instrumentation is also not the one under suspicion: it uses the
`state_probes`-style trap-before-instruction with a one-instruction step-past, so a `BP_GDB`
breakpoint splits the TB and the CPU state is materialised for exactly that PC - the same path
gdb uses to read registers at an arbitrary address. That is an argument, not a measurement; the
four points above are the measurements, and they are what the conclusions rest on.

## How far the leak travels - L4 measured, AP unproven

```
mm_set_regn_stat_ext_ecc_info      copies L bytes into the MM_REGN_STAT_IND
  -> ngmm_send_regn_info_to_L4 @0x903022d0    FUN_8f888556(0xaa,0x2a,0x111,ud,0)
    -> PHONE_RecvRegnStatInd   @0x8fc1eb0c    copies the FULL 0x81-byte sub-services field
                                              per entry into the MN context (+0xdc1),
                                              then memcpy_new(newmsg+0x118, mn_ctx+0xdb0, 0xb0c)
    -> FUN_8fc15066            @0x8fc15066 -> FUN_901c320e(channel 7, event 0x745, newmsg)
```

The `mn_publish` dump contains the 47 leaked bytes **verbatim**, so the disclosure demonstrably
crosses out of the NAS stack into the L4/MN telephony layer and is re-published.
`PHONE_RecvRegnStatInd` copies the whole 129-byte field unconditionally - it does not re-clip to
the declared length, so nothing downstream narrows the exposure.

**Reaches L4: MEASURED. Reaches the AP: UNPROVEN, not refuted.** Grepping every AP-facing
artefact of the leaking runs for the marker gave zero hits - but the emulated AP runs a fixed AT
script that never queries the emergency-number list, and the exec ends shortly after
registration. The final hop depends on runtime subscribers of event `0x745`, not enumerated.

**Aggregation - INFERRED, not measured.** The loop accepts up to 20 entries (`0x13 < uVar8`
break), each with its own sub-services length, so one RegistrationAccept could plausibly stack
~20 × 47 ≈ 940 bytes into a single indication. The multi-entry maximal input was not tested;
the two-entry case only ran to the assert.

## No pointer overwrite anywhere on this path

The destination is bounded by construction: `memset(dst,0xff,0x81)` then a copy of at most
`0x81` into an `0x81` field, entry index capped at `0x13`, last write ending at `msg+0xC3E`
inside a `0xC40` message. **There is no out-of-bounds write on this path and no route to code
execution through it.**

The guard remains conditional on `*(char *)(0x91880260 + 9) == 1`. With the flag clear, the
fatal case becomes a silent read instead - it does not become a write.

## Claims from the previous version of this writeup that are REFUTED

* **"Why it overflows - the encoder side."** `FUN_902e3078` / `ngmm_construct_regist_req`,
  `FUN_90308f3e`, the `+0x90` buffer with capacity `0x80`, the byte-truncated `+0x34` length and
  `FUN_902ea05e` are **not** the mechanism. The measured call chain never enters them, and
  `FUN_902ea05e` writes through `FUN_901b9c08`, a raw bit-stream writer that never calls
  `osa_mem_cpy` and so cannot reach this guard at all.
* **"RINMR makes the UE rebuild its RegistrationRequest, and that forces the crash."** Incidental.
* **"Two SecurityModeCommands / the second forces the re-encode."** The live crashing input has
  one NAS SMC and an AS RRC SecurityModeCommand in slot 4.
* **"`FUN_8ffc5c50(dst,size)` asserts 1035 HERE."** It asserts on the **src** check.
* **"HEAP OVERFLOW with attacker-chosen content."** It is a heap **over-read**.
* **"The out-of-bounds bytes are never written, so this is a pure DoS."** True for `L > available`
  and for the right reason, but **incomplete**: below the boundary the bytes are read and
  forwarded, with no assert.

## Measured call chain

```
ngmm_action_after_send_reg_complete_msg @ 0x902e5a26
  -> ngmm_handle_init_reg_cnf           @ 0x902e3ac2   (call at 0x902e3b0e)
    -> ngmm_send_regn_info_to_L4        @ 0x903022d0   (call at 0x9030230c)
      -> ngmm_set_regn_info             @ 0x8fd138ec   (call at 0x8fd139da)
        -> mm_set_regn_stat_ext_ecc_info@ 0x8f9595e6
           bl osa_mem_cpy               @ 0x8f959744   <-- THE BUGGY COPY
             -> osa_mem_cpy             @ 0x8ffc2b3a
               -> FUN_8ffc5c50(SRC,len) @ 0x8ffc5c50   <-- src checked FIRST
                 -> FUN_8fab82e8        @ 0x8fab82e8 -> ASSERT_FAILURE line 1035
```

## `1035` is not a fingerprint

It is the allocator's generic pre-write validator. [Finding 09](09_ccresp_counter_check_overflow.md)
reaches it by an unrelated CounterCheck path. Two crashes sharing this line number are not
evidence of a shared root cause - distinguish them by the caller, not the assert.

## A separate, untested candidate found while refuting the old mechanism

`ngmm_construct_regist_req` contains an independent, statically-visible defect that is **not**
part of this finding and must not be folded into it:
`osa_mem_cpy(auStack_457, ctx+0x4b2, count*0x65, …)` into an **811-byte stack buffer**,
overflowing at `count > 8` - a stack **write**. No input tested here reaches it, and what
populates `ctx+0x4b0..0x4b2` is unidentified (it is *not* `mm_update_ecc_numbers`, which uses
`+0x48a0..0x48a2` with a `< 0x33` bound). Track separately.

## Running it - the DoS half (confirmed OTA 4/4)

```
export FLASH_SCRIPT=<your reflash-to-stock script>     # required: this vector kills the CP
set -a; . ./12_regaccept_7a_buffmgr_1035.env; set +a
./scripts/bh_quick.sh finding12 \
    QCORE_NAS_INJECT=1 QCORE_NAS_INJECT_SKIP=0 \
    QCORE_NAS_INJECT_HEXES="$QCORE_NAS_INJECT_HEXES"
```

`bh_quick.sh`, not `repro.sh`: a clean warm-up attach is required first, because the GUTI in
the RegistrationAccept (AMF ID `aaffff`) poisons the UE for the next run. qcore needs
`patches/12-qcore-nas-inject-list-and-ngksi-graft.patch`. Read the verdict from `serving message
N/N`, then the assert line, then `AT+CPIN?` - a run that did not deliver its full word tested
nothing.

## Running it - the LEAK half (NOT yet flown)

```
export FLASH_SCRIPT=<your reflash-to-stock script>
set -a; . ./12b_regaccept_7a_leak.env; set +a
./scripts/12_leak_probe.sh finding12leak \
    QCORE_NAS_INJECT=1 QCORE_NAS_INJECT_SKIP=0 \
    QCORE_NAS_INJECT_HEXES="$QCORE_NAS_INJECT_HEXES"
```

**The verdict is inverted**, and `bh_quick.sh` would score it backwards - which is why
`12_leak_probe.sh` exists. Here a dead CP means the declared length overshot the block and you
ran the DoS by mistake. The finding is: word fully served **and** CP alive **and** the
sub-services bytes readable from the AP contain octets that were never transmitted. Every
supplied octet is `0xAA`, so anything else coming back is leaked heap; the script takes a
baseline read-back *before* injecting, so "the field looks odd" can be told apart from whatever
the modem normally reports.

The single most informative pair of runs is the **one-byte control**: the same 108-octet
RegistrationAccept with sub-services length `109`, then `110`. Survive, then die.
Both payloads are in the `.env` files.

`scripts/12_mkleak_hex.py <P> <L>` builds the word for any (supplied, declared) pair and prints
the predicted outcome from the measured pool ladder before you fly it.

A negative on every AT channel - CP alive, and the slog trace showing
`ext_ecc_list [..] subservice len is [..]` at the *declared* length - is a **publishable
result**: it bounds the finding at "internal over-read, does not cross to the AP on this build".
Report it as that, rather than retrying it as a flaky crash.

## Evidence

Committed here:

* `evidence/12_emu_*.txt` - the emulator measurements behind every number above:
  `A_reproduce` (3/3 deterministic, plus cross-box), `B_ie_ablation`, `C_failing_call`,
  `D_7a_content_sweep`, `E_word_ablation`, `F_silent_overread`, `G_leak_sweep`,
  `H_threshold_bisect`, `I_L4_propagation`, `K_pool_ladder`, `M_max_47byte_leak`, and
  `N_ota_payload_validation` - the exact payloads in the `.env` files, run through the emulator.
* `bughunt-seeds/12_bsfz/` - **the actual BSFZ inputs.**
  `site2_crash_h010_sec4_VERIFIED.bsfz` is the input AFL saved from the live campaign that
  produced the `1035` record in `run.sec4/crash.txt`; it reproduces deterministically
  (icount 585203685, 3/3) and byte-identically on hexhive001. `ota_validated/` holds the five
  payloads backing the `.env` files; `ablation/` and `leak/` hold the full variant corpus.
  `h001_sec{4,7,18}.bsfz` are other crashes saved by the same campaign on hexhive001, preserved
  but **not analysed here** - do not assume they are this finding.
* `bughunt-seeds/decode_12_bsfz.py` - prints every seed's NAS plaintexts and splits IE `0x7A`
  into (supplied P, declared L) with the predicted outcome. Run it before flying anything.

Working copies (will not survive the boxes being reused):
`hexhive010:/root/scratch/rc12/EVIDENCE/`, cross-box run
`hexhive001:/root/scratch/rc12/out/X_h001/sweep.log`.
OTA evidence for the DoS: `evidence/12_site2_*.txt`.

**The leak has only been demonstrated in the emulator.** The OTA runs recorded here established
the DoS; the silent-disclosure case has not been run on hardware.
