# 11 - PLMN-match assumption enforced with an assert (`nrcon_mcg.c:3572`)

**Class:** assumption violated → assert → CP death
**Key required:** NONE - pre-security DL-DCCH **Payload:** 16 bytes
**Vector:** `dcchplain-plmnassert` (`kind=rrc-plain`) **Reproduced OTA:** yes, first run

## What it is

`parse_sib1` decodes a SIB1 and, ON SUCCESS, requires its PLMN to match the selected one:

```
if (FUN_8ff4f1f4(0,..) != 1) ASSERT(TRUE == is_plmn_matched)
```

The premise is that this code can only be reached from a cell that has already been
selected - so a SIB1 which decodes cleanly but carries a DIFFERENT PLMN violates an
assumption the firmware enforces with an assert rather than a check.

**Note the channel.** The file is `nrcon_mcg.c` - Master Cell Group config - so this is a
SIB1 carried INSIDE a DL-DCCH reconfiguration: a second route into SIB1 parsing that does
not go through BCCH at all. That is why it succeeds where the whole `bcch-*` class failed
over the air: the bytes arrive on SRB1, not as a broadcast the UE can reselect away from.

## Payload (16 bytes, the payload IS the DL-DCCH RRC PDU)

```
02084060000100020000020000000030
```

## Observed over the air

```
*** DL-DCCH INJECTION FIRED *** PDU #0: replaced 7 bytes with 16 crafted

NRCOM: tgt plmn id:MNC: 0 3 15, MCC: 0 0 1
NRRC: NRIDL: check cell PLMN matched result 0          <-- the mismatch
[ASSERT] TXAS_SystemAssert Modem Assert: NRRC Task  PS CP assert in file
         nrcon_mcg.c line 3572  exp=TRUE == is_plmn_matched
[ASSERT] Modem Assert Exception on core: 0
```

File, line AND the assert expression, all verbatim from the vector - and the log shows the
PLMN check returning 0 immediately before the assert that assumes it cannot. AT silent
within 15 s; slog truncates at ~25.7k lines against ~625k for a clean attach; `AT+CPIN?`
and `AT+C5GREG?` both stop answering. Evidence:
`evidence/dcchplain-plmnassert_nrcon_mcg_3572.txt`.

## Delivery

```
SRSRAN_DCCH_INJECT=1
SRSRAN_DCCH_INJECT_HEX=02084060000100020000020000000030
SRSRAN_DCCH_INJECT_COUNT=1
```

No `_SKIP` and no `_MATCH`: the shot lands on PDU #0, which is pre-SMC by construction.
`kind=rrc-plain` means the payload is the DL-DCCH RRC PDU itself - no wrapping and no
cipher transform.

## Reachability - and what it demotes

No key, no prior interaction, 16 bytes on the FIRST DL-DCCH the network sends. Same class
as findings 01/02/03: anything that can act as a base station can send it.

This **demotes its `key=as` twin** `dcch-plmnassert`, exactly as the vector predicted: the
finding no longer requires "a network holding an AS context". `dcch-plmnassert` keeps
`key=as` because that IS its slot, but for OTA purposes it is now redundant - its blocker
was slot targeting, and this pre-security channel sidesteps that entirely.
