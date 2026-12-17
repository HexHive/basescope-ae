# UERANSIM U13-U15 -- found by the ablation sweep, 2026-08-15

Campaign `EXEC_ID=2026_08_14_23-27`, UERANSIM, 5 arms x 1h.  180 saved crashes across the
arms, all `sig:06` (ASAN aborting on a real fault, not an assert).  They collapse to **18
distinct message sequences** and, from the three representatives triaged so far, **three
sites**.  Stacks symbolised with `addr2line` against `/usr/local/bin/ueransim-fuzz`
(`ASAN_OPTIONS` has `symbolize=0`, so the raw logs are offsets only).

| id | site | class | reproducer |
|----|------|-------|------------|
| U13a | `receiveSib1` -> `asn/utils.hpp` `GetBitStringInt` | Null-Ptr.-Deref. | `17_NPD_sib1_bitstring_null_buf.bsfz` |
| U13b | `asn/rrc.cpp:58` `GetPlmnId` -> uncaught `std::runtime_error` | Uncaught exception / DoS | same reproducer |
| U14 | `nas::IESNssai::Decode` -> `src/utils/octet_view.hpp:53` | Heap-Buffer-Overflow (read) | `18_HBO_nas_ie_nssai.bsfz` |
| U15 | `nas::IEGprsTimer2::Decode` -> `src/utils/octet_view.hpp:53` | Heap-Buffer-Overflow (read) | `19_HBO_nas_ie_gprs_timer2.bsfz` |

## U13 -- the SIB1 path kills the UE TWO independent ways

The single reproducer `MIB -> SIB1` hits two separate defects.  Fixing the first only
uncovered the second: the SEGV disappeared and was replaced by
`terminate called after throwing an instance of 'std::runtime_error'`, still rc=134.
Both had to be fixed before the reproducer survived.

### U13a -- SIB1 optional field dereferenced when absent

    ==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000008
      #0 nr::ue::UeRrcTask::receiveSib1(int, ASN_RRC_SIB1 const&)  src/lib/asn/utils.hpp:121
      #1 nr::ue::UeRrcTask::handleDownlinkRrc(...)                 src/ue/rrc/channel.cpp:150
      #2 nr::ue::UeRrcTask::onLoop()                               src/ue/rrc/task.cpp:61

Reached by `MIB -> SIB1` and nothing else -- two messages from boot, before any NAS state
exists.  `GetBitStringInt<N>()` guards the bit *length*:

    size_t sourceBitLength = source.size * 8 - source.bits_unused;
    if (sourceBitLength < BitCount) return 0;          // upstream guard
    return BitBuffer{source.buf}.readBits(BitCount);   // line 121

The null is NOT `source.buf` -- it is `source` itself.  `receiveSib1` does

    desc.sib1.tac = asn::GetBitStringInt<24>(*plmnIdentityInfo->trackingAreaCode);

and `trackingAreaCode` is ASN.1 OPTIONAL: absent means NULL, and `*NULL` forms a null
reference, so reading `source.buf` (offset 0 in `BIT_STRING_t`) faults at address 0.
A first attempt to guard this INSIDE `GetBitStringInt` failed for exactly that reason -- the
check would itself have to dereference the null reference -- and only moved the fault address
from 0x8 (`source.size`) to 0x0 (`source.buf`).  It has to be guarded at the caller.

Same shape as **U7** ("Unexpected missing SIB1 BarringInfo", Null-Ptr.-Deref., Merged), which
was fixed by adding `if(msg.uac_BarringInfo)`.  U13a is that same bug in a sibling optional
field that never got the guard -- so a sibling of U7, not a variant of it.  The three
neighbouring `list.array[0]` accesses have no `count` check either and are guarded too.

### U13b -- malformed RRC throws, nothing catches

    terminate called after throwing an instance of 'std::runtime_error'
      what():

`asn/rrc.cpp:58` `GetPlmnId()` does `if (value.mcc == nullptr) throw std::runtime_error("")`.
Nothing on the RRC receive path catches, so one malformed DL PDU takes the UE down through
`std::terminate`.  Patch `0001` already gives the NAS path this containment
(`DecodeNasMessage` -> `catch (const std::exception &)` -> drop the PDU); RRC had none.
Fixed the same way, at `handleDownlinkRrc`.

## U14 / U15 -- unbounded OctetView read from optional NAS IEs

    ==ERROR: AddressSanitizer: heap-buffer-overflow
      #0 nas::IESNssai::Decode(OctetView const&, int)     src/utils/octet_view.hpp:53
      #1 nas::IENssai::Decode(...)                        src/lib/nas/base.hpp:145
      #2 NasMessageBuilder::optionalIE<nas::IENssai>(...)::{lambda(OctetView const&)}

    ==ERROR: AddressSanitizer: heap-buffer-overflow
      #0 nas::IEGprsTimer2::Decode(OctetView const&, int) src/utils/octet_view.hpp:53
      #1 NasMessageBuilder::optionalIE<nas::IEGprsTimer2>(...)
      #2 nas::DecodePlainMmMessage(OctetView const&, nas::EMessageType)

Same root cause: `OctetView` carried a literal `// TODO: add bound check` and its `peek()`,
`peek(offset)` and `read()` indexed `data[]` with no comparison against `size`.
`optionalIE<T>` calls `T::Decode` without bounding the read against the remaining length, so
any truncated optional IE overruns.  `readOctetString()` already threw
`std::out_of_range("Invalid arguments for readOctetString")` for exactly this -- which is
**U10** -- but the single-octet accessors did not.

U14/U15 are therefore best read as *new instances of the U10 defect class* in IEs not
previously listed (NSSAI, GPRS Timer 2), rather than as an unrelated bug.

## These are NOT reproducible under our patch stack

`patches/ueransim/0006-nas-asn-bound-OctetView-reads-and-guard-a-null-bit-s.patch` bounds
the three accessors (throwing `std::out_of_range`, which patch `0001`'s NAS `catch
(const std::exception &)` turns into a dropped PDU) and null-guards `GetBitStringInt`.  With
that patch applied, all three reproducers run to completion without a crash -- VERIFIED on
a rebuilt image, `standalone OK` and 0 crashes saved for all three.

The patch exists **for us, not for upstream**: a target that dies mid-word makes the SUL
child stop writing output, `qemu_sul_server.py` pads the remainder with `STOP`, and the
learner builds states out of a crash signal instead of protocol behaviour.  The findings
themselves stand on the evidence recorded here and on the three `.bsfz` reproducers, which
are kept so they can be replayed against an UNPATCHED build.

Reproduce without the patch:

    git -C ueransim-dev/UERANSIM revert --no-commit <the 0006 commit>
    make build-ueransim-fuzz
    # then feed the .bsfz on stdin to $UE_BIN, or run it as a 1-seed corpus

## Caveats

* Only 3 of the 18 distinct sequences were triaged, and only the top 3 stack frames of each.
  Four defects is a **lower bound**; the remaining 15 sequences may hold more.
* U13 needed three attempts.  Each fix revealed the next fault on the same input, so
  "the reproducer no longer crashes" is the only claim worth making -- not "the site is
  fixed".  Verify by running, never by reading the patch.
* Crash counts per arm were baseline 17, grammar 0, coverage 42, basescopewomem 58,
  basescopewmem 63 -- so the learned-seed arms found ~3.5x what the stateless one did, but
  that is a single 1h run with `NRUNS=1` and carries no variance estimate.
