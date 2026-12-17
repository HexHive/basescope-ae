# 04 -- `ngmm_cag_info_dealloc` on a corrupted descriptor (protected DL NAS)

**Class:** Data Abort on a teardown path  **Key required:** NAS security context
**Delivered by:** the CORE, not the gNB

## Why this one needs qcore

A gNB **cannot** deliver this class at all: it transports NAS transparently and holds no
NAS keys. Only the core can emit a NAS message the UE accepts as authentic. Hence the
separate qcore patch, which swaps the inner plaintext AFTER the security wrapper is
assembled but BEFORE the NIA2 MAC is computed, so the MAC authenticates the crafted bytes.

## THE PAYLOAD TRAP -- applies to every `nas` / `nas-prot` vector

`build_nas_dl_tb` MACs with `K_NASINT_HW` but CIPHERS with `K_NASENC`, while the firmware
deciphers with `K_NASENC_HW`:

```
K_NASENC    = 2a078064d398a1084e2ee97f1838b3e8
K_NASENC_HW = 84c5fdebf7f4b528eb53fc456522a222
```

craft.py's bytes are therefore **PRE-CIPHER input**: integrity passes, then the firmware
deciphers them into a DIFFERENT message. Recover what it actually parses (NEA2 = AES-CTR,
symmetric):

```
wire = nea2_cipher(K_NASENC,    count=2, NAS_BEARER_3GPP, DL, craft_bytes)
P'   = nea2_cipher(K_NASENC_HW, count=2, NAS_BEARER_3GPP, DL, wire)

craft.py : 7e00c60100052e0101d31412015001   msg_type 0xc6 -> not a 5GMM DL type
P'       : 2e1e47e0658d7864437e9d8012750d   msg_type 0x47 -> Dereg Request (UE-terminated)
```

qcore negotiates NEA0, so injected bytes are read literally -- **inject P', never
craft.py's bytes**.

## Mechanism

The `0x47` is rejected for a bad access_type (5GMM Status cause 96) and the REJECTION
CLEANUP calls `ngmm_cag_info_dealloc` on a descriptor the bit reader already corrupted.
This is a TEARDOWN path, not a CAG-IE-parsing path -- a well-formed CAG list corrupts
nothing (measured: "set cag_info_listP false", 0 asserts).

## Observed

```
NGMM: ngmm_cag_info_dealloc() called
[ASSERT] ... MM Task  PS CP assert ... exp=Abort exception handler !
[ASSERT] Data Abort Exception on core: 0
[ASSERT] ... lr = 0x8f8626db  pc = 0x902e9de6
```

`pc=0x902e9de6` is 8 bytes from the emulator's abort PC `0x902e9dde` -- same routine.
Evidence: `evidence/nasprot-cagfree_ngmm_cag_info_dealloc.txt`

## SKIP map (qcore protected DL NAS, logged when armed)

```
#0  7e 00 5d  Security Mode Command        <- SKIP=0 kills registration
#1  7e 00 42  Registration Accept
#2  7e 00 54  Configuration Update Command <- this vector's slot (nas_count=2)
```
