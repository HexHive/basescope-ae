# 01 -- UPER bit reader with no length check (`FUN_901b968c`)

**Class:** out-of-bounds read -> Data Abort (memory-safety, not a guard)
**Key required:** none  **Pre-auth:** yes  **Severity:** high

## What it is

`FUN_901b968c` (body `0x901b968c`-`0x901b96e1`) is the UPER bit reader. It advances its
cursor from attacker-controlled length fields without bounds-checking the source buffer, so
a crafted RRC message walks the cursor off the end and dereferences it.

## Reproduced over the air -- TWO delivery vectors, ONE root cause

| vector | channel | payload | size |
|---|---|---|---|
| `ccch-oob` | DL-CCCH, replaces Msg4/RRCSetup | `20000e040020` | 6 B |
| `dcchplain-oob` | pre-SMC DL-DCCH on SRB1 | `00f3c0344dbc9aba7f35c303200007fffffc` | 18 B |

Both land in the same reader, so this is counted as ONE vulnerability with two vectors.

## Observed

```
[ASSERT] ... NRRC Task  PS CP assert ... exp=Abort exception handler !
[ASSERT] Data Abort Exception on core: 0
[ASSERT] r4 = 0xb0a126e4 ... lr = 0x901b96bf  pc = 0x901b96c6
```

`lr` minus the Thumb bit = `0x901b96be`, which is `ldrb r1,[r4,#0x0]` inside the reader.
`r4` is the wild cursor: a real address **+ 0x20000000**.

Evidence: `evidence/ccch-oob_FUN_901b968c.txt`

## Reachability

No key and no prior interaction. The CCCH vector replaces the very first message the
network sends to a connecting UE, so anything that can act as a base station can send it.

## Note on the raw-log gap

The `dcchplain-oob` (vector B) baseband log was overwritten during the campaign and has not
been re-captured; vector A's log is included. The crash itself was observed for both.
