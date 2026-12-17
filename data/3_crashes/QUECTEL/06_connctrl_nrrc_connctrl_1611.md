# 06 -- `nrrc_connctrl.c:1611` assert (NRRC task)

**Class:** assert / DoS  **Key required:** AS security context  **Payload:** 17 bytes

```
payload  10215d5db4fb90c6afc6f6ecfe9e46cd54
assert   nrrc_connctrl.c:1611   NRRC task
         exp=0
```

Delivered post-AS-SMC via `SRSRAN_DCCH_INJECT_SKIP=5` (see finding 05 for why).
Evidence: `evidence/dcch-connctrl.txt`

Distinct from findings 05 and 07: different file, different task (NRRC vs nr_hal_rx vs MM),
different assert expression -- three separate paths, not one crash reported three ways.
