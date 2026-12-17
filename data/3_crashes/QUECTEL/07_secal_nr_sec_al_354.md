# 07 -- `nr_sec_al.c:354` unsigned underflow (MM task)

**Class:** unsigned underflow caught by an assert  **Key required:** AS security context
**Payload:** 19 bytes

```
payload  288089aa482f7cebcfcb77e80d3d0892000590
assert   nr_sec_al.c:354   MM task
         exp=(outputLength <= a_msg_Ptr->no_buffer_ptr)
         info=[buffer_len=4 error]
```

The diagnostic (`buffer_len=4 error`) printed by the firmware matches the unsigned-underflow
description in the original finding. Delivered post-AS-SMC via
`SRSRAN_DCCH_INJECT_SKIP=5`. Evidence: `evidence/dcch-secal.txt`
