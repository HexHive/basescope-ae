# 08 - SRB1 re-typed as a data bearer (`nr_pdcp_tx.c:2233`)

**Class:** control-plane DoS - the UE dies on its OWN next control-plane transmit
**Key required:** AS security context **Payload:** 309 bytes
**Vector:** `dcch-pdcptx` **Reproduced OTA:** yes, 2 independent runs

## What it is

`nr_pdcp_tx_cmd_nr_rrc_transmit_control_plane_sdu_request_handler` looks the transfer
entity up by the `EntityId` in the request and requires it to be signalling:

```
if (entity[8] != 0) ASSERT(NR_RB_TYPE_SIGNALLING == transfer_entity_ptr->RB_Type)   @0x8fa9e0b2
```

This is **not** an OOB. The id and the table index are both range-checked immediately above
(asserts `0x8b3` and `0x8b6`), so the entity resolves fine - its `RB_Type` is simply not
SIGNALLING. A crafted downlink RRC message re-types **SRB1 itself** as a data bearer, and
because SRB1 carries all subsequent signalling, the control plane goes down entirely. The
fault is reached from the downlink but trips on the **uplink**.

## Observed over the air

```
NR_PDCP_RX: nr_l2_rx_cmd_config_radio_bearer_handler, nr_entity_id=1, rb_id=1, RB_Type=1
NR_PDCP_TX_normal:<nr_pdcp_tx_cmd_drb_configure> tx_entity_index=4, EPS_ID=1, NR_entityid=1, RB_ID=1
...LING == transfer_entity_ptr->RB_Type info=[]
[ASSERT] Modem Assert Exception on core: 0
```

`nr_entity_id=1` is **SRB1**, carrying `RB_Type=1` (**data**) and then run through
`drb_configure` - exactly the emulator's measurement. The assert text is truncated at the
left by the log parser; `LING ==` is the tail of `NR_RB_TYPE_SIGNALLING ==`.

AT goes silent within 15 s; slog truncates at ~47k lines against ~625k for a clean attach;
`AT+CPIN?` and `AT+C5GREG?` both stop answering. Evidence:
`evidence/dcch-pdcptx_nr_pdcp_tx_2233.txt`.

## Delivery - and the slot-stability trap

The payload replaces one DL-DCCH PDU on SRB1 after AS security is up. Results across three
runs, which are worth recording because they show what the crash does and does NOT depend
on:

| run | slot the payload replaced | `RB_Type` seen | outcome |
|---|---|---|---|
| 1 | Registration Accept | 1 (data) | **assert fired** |
| 2 | AS SecurityModeCommand | 0 (signalling) | no 2233 assert; connection died on `T304_EXP_IND` |
| 3 | **Configuration Update Command** (the vector's documented slot) | - | **assert fired** |

Run 2 is a natural negative control: the same 309 bytes at the wrong slot do **not** produce
this assert, so the crash is not a generic side effect of injecting a large PDU.

**DL-DCCH slot order is NOT stable run to run.** An Auth Request retransmission or an extra
7-byte PDU shifts every later index, so a fixed `_SKIP` lands on a different message each
run - that is the only reason run 2 missed. Use content matching instead:

```
SRSRAN_DCCH_INJECT_MATCH=28830fc0     # Configuration Update Command, whatever index it is
```

Stable 4-byte prefixes (the MAC-I/COUNT bytes after them differ every run):

| prefix | message |
|---|---|
| `28854fc0` | Authentication Request |
| `28824fc0` | NAS Security Mode Command |
| `3402012001013400` | AS RRC SecurityModeCommand (fully stable, 8 B) |
| `28866fc0` | Registration Accept |
| `28830fc0` | Configuration Update Command |

## Reachability

Needs an AS security context, so this is not pre-authentication - but it is delivered by an
ordinary downlink RRC message on an established SRB1, and the result is a complete loss of
the control plane rather than a recoverable error.

## Note on the harness

`logger.log_warning` does **not** reach `gnb.log` in this build, so the original "replacing
a N-byte PDU" message was invisible and a fired injection looked identical to one that never
ran. The injector now prints `*** DL-DCCH INJECTION FIRED ***` to stderr. If you are on an
older build, do not infer "did not fire" from the absence of that line.
