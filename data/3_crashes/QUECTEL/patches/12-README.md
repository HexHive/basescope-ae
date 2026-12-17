# Patches for finding 12

* `12-qcore-nas-inject-list-and-ngksi-graft.patch` - qcore `5g-libs/nas/src/nas_context.rs`.
  Two things: `QCORE_NAS_INJECT_HEXES=<hex,hex,…>` serves a LIST of crafted plaintexts to
  consecutive protected DL NAS messages (a multi-message word needs more than one slot), and
  the **ngKSI graft**, which copies the live key set identifier into a crafted
  SecurityModeCommand. Without the graft the UE rejects the SMC whenever its ngKSI disagrees
  with the one the seed recorded, and the rest of the word is never transmitted - measured as
  1/3 and 1/4 deliveries.

* `12-qcore-ksi-pin-INSUFFICIENT.patch` - qcore `qcore/src/data/ksi.rs`. `QCORE_NAS_KSI=<n>`
  biases the key set counter so the first authentication uses `n`. Kept because it is inert
  unless set and documents a dead end: it does **not** solve the ngKSI problem, because the
  number of authentications a qcore process has served before the armed attach varies (a
  stray camp during startup shifts it), and clamping `inc()` instead breaks qcore's own
  `RetryWithNewKSI` recovery outright. The graft is the fix; this is the attempt that wasn't.
