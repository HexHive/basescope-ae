# 03 -- NAS container overruns its destination (`nrcon_mcg.c:3659`)

**Class:** buffer overrun caught by an assert  **Key required:** NONE  **Severity:** high

## What it is

A pre-security DL-DCCH RRC PDU carrying a NAS container longer than the fixed destination
buffer it is copied into. The firmware's own length check fires:

```
[ASSERT] TXAS_SystemAssert Modem Assert: NRRC Task  PS CP assert in file
         nrcon_mcg.c line 3659
         exp=nas_container_ptr->octetLen <= sizeof(nras_security_on_handover_ind.container.value)
```

The assert prints the file, the line AND the length-check expression itself.

## Payload (65 B, `kind="rrc-plain"` -- the payload IS the DL-DCCH RRC PDU)

```
000893a12def4f739f1bbfac5cf15c190a07981c243d0a0df21f8b00847e484e77e5456f
e4803d0b96e707216e4c1078eaba69a8be8de5a741a0bb46e131a337bd
```

No wrapping and no cipher transform. Evidence:
`evidence/dcchplain-nascontainer_nrcon_mcg_3659.txt`

## Reachability

No key, no prior interaction, 65 bytes on the FIRST DL-DCCH the network sends. This moves
the finding from "a network holding an AS context" to "anything that can be a base
station", which makes its `key=as` twin (`assmc-nascontainer`) redundant for OTA purposes.

Emulator agrees, with **bit-reader OOB reads = 0**.
