# 12c - SECOND DELIVERY VECTOR for finding 12: the AS SecurityModeCommand path

**This is NOT a separate vulnerability.** It was briefly recorded as "finding 13" and that was
wrong; the claim is retracted here.

**Root cause:** identical to [finding 12](12_regaccept_7a_buffmgr_1035.md) - the over-long read
in `mm_set_regn_stat_ext_ecc_info` @ `0x8f9595e6`, copy at `0x8f959744`, whose sub-services
length octet is validated only against the destination size.
**Verified by hooking both:** replaying seed `2869e68a2ae4` hits `0x8f9595e6` (2x) and the copy
at `0x8f959744` - the same site finding 12 documents.
**Reproduced OTA:** yes - 2 of 2 runs.

## Why it is worth keeping as a distinct VECTOR

| | finding 12's word | this word |
|---|---|---|
| trigger before the fault | **NAS** SecurityModeCommand (RINMR) | **AS/RRC** SecurityModeCommand |
| failing pointer offset in its 40-byte block | 8 | 15 |
| bytes read | 35 | **55** |
| over-read past the block | 3 B | **30 B** |
| precondition | NAS ctx + RINMR | NAS + AS ctx, **no RINMR** |

Same defect, but a **10x larger over-read** and a weaker precondition, so it is the stronger
variant to cite for impact. Both quantities come from hooking `0x8fab831a`, the branch inside
`FUN_8fab82e8` that runs ONLY on the failing check.

> **Careful with those numbers.** `osa_mem_cpy` validates BOTH pointers -
> `FUN_8ffc5c50(src,size)` then `FUN_8ffc5c50(dst,size)` - so an over-long READ trips the same
> "Writing in buffer memory beyond the allocated size" assert. The offset/length above describe
> **whichever pointer failed validation**, which for this defect is the SOURCE (the received IE
> block), not the destination. An earlier revision called it "dst"; that was an assumption.

## How it was separated, and why that was not enough

The two words were told apart by the failing-branch registers (offset 8 vs 15, length 35 vs 55)
and by which message precedes the crash. Both signals are real, and both are explained by one
defect with a different attacker-chosen length - the sub-services length octet lives INSIDE the
IE content and need not track the IE's own length, which is why `2869`'s `0x7A` is 19 octets
while its read is 55. Distinguishing signals are not by themselves evidence of distinct root
causes; only hooking the candidate site settled it.

## Reproduced over the air

```
[ASSERT] TXAS_SystemAssert Modem Assert: MM Task  PS CP assert in file
         PS/sdi/osa/threadx/src/osa_threadx_buff_mgr.c line 1035
         exp=Writing in buffer memory  beyond the allocated size
```

Both runs killed the CP at t=15s (`AT+CPIN?` silent). The first wrote no assert at all and the
second captured it - the finding 09 rule again: for an allocator-corrupting fault a CP death
with a truncated log is a POSITIVE to re-run, not an inconclusive.

Delivery, all confirmed in-run (`serving message 2/2`, `DL-DCCH INJECTION FIRED` = 1):

| slot | carrier | payload |
|---|---|---|
| protected DL NAS #0 | qcore | `7e005d020002f0f0e1360102` (NAS SMC, ngKSI grafted) |
| protected DL NAS #1 | qcore | `7e0042…7a0013…` Registration Accept, `0x7A` x19 |
| first DL-DCCH after registration | gNB | `200800` - **AS SecurityModeCommand** |

The third one is the whole point and is why this needs the gNB as well as the core: the
normal attach sends its AS SMC *before* the Registration Accept, so a faithful replay has to
inject a SECOND one afterwards, once the `0x7A` data is stored.
`SRSRAN_DCCH_INJECT_MATCH=28830fc0` targets the first post-registration DL-DCCH.

Evidence: `evidence/13_assmc_1035_OTA.txt`.

## What is NOT yet established

* **Which call site** performs the 55-byte write. `lr` at the failing branch is the immediate
  caller (`FUN_8ffc5c50`), not the originator, so the ultimate writer still needs a stack walk
  or a hook on the `memset`/`osa_mem_cpy` entry correlated to this icount.
(OTA reproduction is done -- see above.)


## 12d - the same vector, at the largest over-read measured (seed19_04407681)

From `data/XX_REPRO_UDX710/` (branch `feat/blackbox-quectel`), which re-triaged all 581 crash
files into 43 distinct inputs. Seven of those were new to this tree by content; **none is a new
defect** - five are finding 11, two are finding 12. One of the two is the best PoC yet for
finding 12's over-read.

`seed19_04407681` uses this same AS-SecurityModeCommand word, but its `0x7A` IE is only **5
octets** - `7a 0005 57 01 38 36 00` - while its sub-services length octet declares **54**, so
the copy reads **53 octets past the IE**. Smallest payload, largest over-read:

| input | vector | sub-services length vs remaining | reads past |
|---|---|---|---|
| `c5a6715be4a9` (12) | NAS SMC / RINMR | - | 3 B |
| `2869e68a2ae4` (12c) | AS SMC | - | 30 B |
| `abb3bf192c0b` | AS SMC | 51 declared, 6 remain | 45 B |
| **`044076813597` (12d)** | **AS SMC** | **54 declared, 1 remains** | **53 B** |

**Reproduced OTA, first run** - `serving message 2/2`, the assert captured without needing the
finding-09 re-run, CP dead at t=15s. Evidence:
`evidence/12d_seed19_53byte_overread_OTA.txt`.

Delivery is byte-identical to 12c except for the Registration Accept:

```
QCORE_NAS_INJECT_HEXES=7e005d020002f0f0e1360102,\
7e0042010177000bf200f130aaffff0000aaaa54074000f13000000115020101210101500200007a00055701383600
SRSRAN_DCCH_INJECT=1 SRSRAN_DCCH_INJECT_MATCH=28830fc0 SRSRAN_DCCH_INJECT_HEX=200800
```

This is the one to cite for impact: a 5-octet IE that reads 53 octets of adjacent heap, on the
path the colleague's analysis shows leaks up to 47 B to L4 when it lands below the block
boundary instead of above it.
