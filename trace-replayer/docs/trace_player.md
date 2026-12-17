Base Jmp Trace Player
=====================


What is this program implementing?
----------------------------------

This program is using a _"real"_ (depending on the configuration, that you set ^^) UE to play a certain pre-defined trace against it.
The format should be agnostic to the Core Network and be usable by a generational fuzzer or a framework, user etc. that can write YAML files.
The goal is to verify that the UE is behaving in an expected way, or to find discrepancies in its behavior.

How does it work?
-----------------

The program gets a YAML file that contains a trace that should be played back with a UE.
The YAML has two main parts, that have to be set for the replay to work:

    1. Configuration: Parameters that are required for building a valid context.
       For example: the SUPI, keys, RAND, AUTN, ... 
       They should be specified, to inspect the trace later on and gain more insights.
       Also, some must be fixed, since the Core Network *must* have e.g. Sim Card secrets available ahead of time for successful authentication.

    2. Trace Flow: A Sequence of messages, that specifies what messages are sent and 
       expected to be received. I.e. A MIB message is sent, whereafter a RRC Setup Request is received.
       The flow is processed one-by one, i.e. the first message is processed, the second, and so on..
       The subjective is to make the message also configurable, e.g. add some fields that can be modified e.g. added, removed,...
       Something that a Fuzzer might be interested in ;)

What happens if trace definitions are not met?
----------------------------------------------

The trace definition may diverge from the actual play.
E.g. because an unexpected message has been received.
For this, scenario two options exist:

   1. The trace play is aborted (safe mode).
      We do not know what to expect from the validity of the trace,
      so we stop and inspect why the expected message is invalid.
   2. The trace play is continued (unsafe mode).
      We cannot assume what is happening, so we only log it and stop after a while.
      This mode is useful for learning an implementation.

The only constraint for the unsafe mode is that we have to know **how many** messages we can expect before we go on.
Usually this is one, but for certain message types, this could differ (which??).

How does a YAML definition look like?
-------------------------------------

Let's provide a small example:

```yaml
**Base Jmp Trace Player Configuration**
> Example configuration for fuzzing, leraning and manual probing

---
config:
   ue_crypto:
      opc: "64097b52589f63f12eec5172b49929d9"
      ki: "00000000000000000000000064617665"
      nas:
         rand: "\x01e\xb0n\x1d)e\xb7O\t\xf2\xc2\xe8\r\xcaC"
         autn:
            autn_xor_ak: "Y_\x95\xc4y\xc1"
            autn_amf: "\x80\x00"
            autn_mac: "\x91\x1a\x96\xc2CJ\xec\xda"
         abba: "\x00\x00"
         preferred_int_algo: 2
         preferred_ciph_algo: 2
   guami:
      amf_set_id: 0x3F
      amf_pointer_id: 0xAA
      amf_region_id: 0x0AA
   me:
      imei: "353490069873319"
      imeisv: "4370816125816151"
   usim:
      supi: "001011234567895"
   core:
      mnc: "001"
      mcc: "001"
      tac: 0x0001
      cell_id: "00000001"
      req_rinmr: True

target:
   binary: "../../../1_simulated_setups/UERANSIM/gdb/start_ue.sh"
   shim_adapter: "UERANSIM"

actions:
   - out:
      # ========================================================
      # === INFO: This is where the RRC State Machine starts ===
      # ========================================================
      - msg:
         prot: "RRC"
         type: "MIB"
         nested: None # optional (if omitted, the default is None)
      - msg:
         prot: "RRC"
         type: "SIB1"
   - in:
      - msg:
         prot: "RRC"
         type: "RRCSetupRequest"
   - out:
      - msg:
         prot: "RRC"
         type: "RRCSetup"
   - in:
      - msg:
         prot: "RRC"
         type: "RRCSetupComplete"

         # ===========================================================
         # === INFO: This is where the NAS-MM State Machine starts ===
         # ===========================================================
         nested:
            - msg:
               prot: "NAS-MM"
               type: "RegistrationRequest"
               nested: None

   # TODO: We should omit RRC DL/ULInformation Transfer later
   # from the uppermost layers. At some point they are just noise.
   # For now, we do it simple, and optimize later.
   - out:
      - msg:
         prot: "RRC"
         type: "DLInformationTransfer"
         nested:
            - msg:
               prot: "NAS-MM"
               type: "AuthenticationRequest"
   - in:
      - msg:
         prot: "RRC"
         type: "ULInformationTransfer"
         nested:
            - msg:
               prot: "NAS-MM"
               type: "AuthenticationResponse"
   - out:
      - msg:
         prot: "RRC"
         type: "DLInformationTransfer"
         nested:
            - msg:
               prot: "NAS-MM"
               type: "SecurityModeCommand"
   - in:
      - msg:
         prot: "RRC"
         type: "ULInformationTransfer"
         nested:
            - msg:
               prot: "NAS-MM"
               type: "SecurityModeComplete"
               # Why do we have this nested msg here? 
               # - Because the Core Network set the RINMR flag
               # - RINMR: Retransmission of the Registration Request
               nested:
                  - msg:
                     prot: "NAS-MM"
                     type: "RegistrationRequest"
   - out:
      - msg:
         prot: "RRC"
         type: "DLInformationTransfer"
         nested:
            - msg:
               prot: "NAS-MM"
               type: "RegistrationAccept"
   - in:
      - msg:
         prot: "RRC"
         type: "ULInformationTransfer"
         nested:
            - msg:
               prot: "NAS-MM"
               type: "RegistrationComplete"

      - msg:
         prot: "RRC"
         type: "ULInformationTransfer"
         nested:
            - msg:
               prot: "NAS-MM"
               type: "ULNASTransport"
               nested:
                  # ===========================================================
                  # === INFO: This is where the NAS-SM State Machine starts ===
                  # ===========================================================
                  - msg:
                     prot: "NAS-SM"
                     type: "PDUSessionEstablishmentRequest"

   - out:
      # I strongly believe, that this message is not needed
      # TODO: lets test that later ;)
      - msg:
         prot: "RRC"
         type: "DLInformationTransfer"
         nested:
            - msg:
               prot: "NAS-MM"
               type: "ConfigurationUpdateCommand"
      - msg:
         prot: "RRC"
         type: "DLInformationTransfer"
         nested:
            - msg:
               prot: "NAS-MM"
               type: "DLNASTransport"
               nested:
                  - msg:
                     prot: "NAS-SM"
                     type: "PDUSessionEstablishmentAccept"
                  # We could have multiple nested messages, that are expected,
                  # since NAS has a PayloadContainer and a NASContainer.
                  # For reference see our parsing: (src/NAS/decoder.py:97-120)
```

### Regarding Lists of `in` and `out` messages

The reason we have msg in `in` and `out` is that we can have multiple messages that we expect to be sent or received. 
This reflects reality :'-)

How are wildcards handled?
--------------------------

The `msg` field has an option `prot: *`, that is a wildcard for all messages.
This way, we can ignore the message and only wait for the next one.
The remaining fields are ignored and must not be set.

Of course, this wildcard only works for the `in` field, since we cannot send a wildcard message.

To give an example:

```yaml

config:
   <SNIP>

target:
   <SNIP>

actions:
   - out:
      - msg:
         prot: "RRC"
         type: "MIB"
         nested: None
   - in:
      - msg:
         prot: "*"
   - out:
      - msg:
         prot: "RRC"
         type: "RRCSetup"
```

Proposed Features and Ideas
---------------------------

### Fuzzer Compatibility

- We might want to add a field: `mod` for each message, that changes ASN.1 fields
- This way a fuzzer can change the fields and see how the UE reacts.
- Ideally, a fuzzer would have this well-defined interface to interact with the UE.

### Learning Mode

- Also add timers instead of only relying on the number of messages, that are expected.

### Shim Adapters

- The shim adapter is used to interact with the UE.
- Ideally, this script should not change, but only the shim adapter.
- Because all UEs speak the same language, right? :-)