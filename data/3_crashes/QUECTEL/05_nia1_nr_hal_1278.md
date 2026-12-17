# 05 -- `nr_hal.c:1278` assert (nr_hal_rx task) -- THREE BYTES

**Class:** assert / DoS  **Key required:** AS security context  **Payload: 3 bytes**

```
payload  200808
assert   nr_hal.c:1278   nr_hal_rx task
         exp=0x80000000 < ouputPdu_Ptr->specificInfo
```

## Delivery

`SRSRAN_DCCH_INJECT_SKIP=5` puts the shot AFTER the AS SecurityModeCommand. `key=as`
payloads replaced at PDU #0 are pre-SMC and the UE discards them. The hook substitutes the
RRC PDU before `pack_rrc_pdu`, so srsRAN applies real PDCP integrity/ciphering and the UE
accepts it.

Evidence: `evidence/dcch-nia1.txt`

## Note

Notable purely for size: **3 bytes** on an established, integrity-protected SRB1.
