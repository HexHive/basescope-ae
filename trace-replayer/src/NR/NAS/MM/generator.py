"""
GENERATOR (AMF -> UE)

5GS Mobility Management (5GMM) messages
- Authentication Request 8.2.1
  - initiate authentication of the UE identity.
- Authentication Result 8.2.3
  - provide result of EAP authentication of the UE identity.
- Authentication Reject 8.2.5
  - indicate that the authentication procedure has failed and
    that the UE shall abort all activities.
- Registration Accept 8.2.7
- Registration Reject 8.2.9
- DL NAS Transport 8.2.11 (not handled)
 - transport message payload and associated information to the UE.
- De-Registration Accept 8.2.13 (MO)
- De-Registration Request 8.2.14 (MT)
- Service Accept 8.2.17
  - accept the service request procedure.
- Service Reject 8.2.18
  - reject the service request procedure.
- Configuration Update Command 8.2.19
- Identity Request 8.2.21
  - request the UE to provide specified identity.
- Notification 8.2.23
  - notify the UE to initiate a service request procedure.
- Security Mode Command 8.2.25
  - establish NAS signalling security.
- Network slice-specific authentication command 8.2.31
  - authentication of a slice, the UE is registered to.
- Network slice-specific authentication result 8.2.33
  - indicating the result of the network slice-specific authentication and authorization procedure.

SECURITY PROTECTED 5GS NAS message 8.2.28
-> Wrapper for actual Plain NAS message
-> Bi-directional
-> Not a message type!

- 5gmm status 8.2.29
  - sent by amf or ue at any time to report certain error conditions.
  - bi-directional
"""

from enum import IntEnum
from context.nrue import NRContext
from pycrate_mobile.TS24501_FGMM import (
    FGMMAuthenticationRequest,
    FGMMAuthenticationResult,
    FGMMAuthenticationReject,
    FGMMRegistrationAccept,
    FGMMRegistrationReject,
    FGMMDLNASTransport,
    FGMMMODeregistrationAccept,  # Mobile Originated (i.e. AMF accepts)
    FGMMMTDeregistrationRequest,  # Mobile Terminated (i.e. UE has to accept)
    FGMMServiceAccept,
    FGMMServiceReject,
    FGMMConfigurationUpdateCommand,
    FGMMIdentityRequest,
    FGMMNotification,
    FGMMSecurityModeCommand,
    FGMMStatus,
    FGMMNetworkSliceSpecAuthCommand,
    FGMMNetworkSliceSpecAuthResult,
)  # 24.501
from pycrate_crypto.EAP import EAP, EAPPacketCode
from pycrate_mobile.TS24501_IE import (
    NASSecAlgo,
    UESecCap,
    Add5GSecInfo,
    NAS_KSI,
    FGSIDGUTI,
    PLMN,
    NSSAI,
    L_SNSSAI,
    FGSNetFeat,
    FGSPTAIList,
    FGSTAI,
    _PTAIList2,
    _PTAIList0,
    DeregistrationType,
)
from time import struct_time

from NR.NAS.encoder import nas_plain_encode, nas_security_encode
from config.log_cfg import logger
from typing import Tuple

# C.f. for generation: https://www.youtube.com/watch?v=bOnSoqgwF8M
# And some info on pycrate itself


def nas_dl_authentication_request(ue: NRContext) -> FGMMAuthenticationRequest:
    # NGKSI.TSC, NGKSI.VALUE, ABBA must be set
    msg = FGMMAuthenticationRequest()

    # TSC = 0 ; Native security context
    # VALUE = 1 ; Security Context Number (arbitrary)
    msg["NAS_KSI"].set_val([[ue.nas_context.tsc, ue.nas_context.key_set_identifier]])  # TSC, VALUE
    msg["ABBA"].set_val({"V": ue.nas_context.abba})  # TV

    # RAND, AUTN must be set
    msg["RAND"].set_trans(False)
    msg["RAND"].set_val({"V": (ue.nas_context.rand)})  # TV

    msg["AUTN"].set_trans(False)
    msg["AUTN"].set_val(
        {
            "V": [
                (ue.nas_context.autn_seq_xor_ak),
                (ue.nas_context.autn_amf),
                (ue.nas_context.autn_mac),
            ]
        }
    )

    return msg


# If EAP authentication is used, the AMF sends
# the Authentication Result message to the UE.
# However, the UE must be able to handle (out-of-order)
# ARs and malformed ones, even if they are not supported
# in software such as open5gs.
def nas_dl_authentication_result(ue: NRContext) -> FGMMAuthenticationResult:
    # NGKSI.TSC, NGKSI.VALUE, ABBA must be set
    msg = FGMMAuthenticationResult()

    # TSC = 0 ; Native security context
    ksi = NAS_KSI(
        val={"TSC": ue.nas_context.tsc, "Value": ue.nas_context.key_set_identifier}
    )
    msg["NAS_KSI"].set_val([ksi.get_val()])

    msg["ABBA"].set_val({"V": ue.nas_context.abba})  # TV

    # EAP message, defined in RFC 3748
    # https://datatracker.ietf.org/doc/html/rfc3748

    eap_mgs = EAP()
    eap_mgs["Code"].set_val(EAPPacketCode.Failure.value)  # Response
    eap_mgs["Ident"].set_val(1)  # Arbitrary
    eap_mgs["Len"].set_val(4)  # Arbitrary !! # NOTE: Heap Overflow on UERANSIM
    eap_mgs["Data"].set_val(b"")  # Arbitrary

    msg["EAPMsg"].set_trans(False)
    msg["EAPMsg"].set_val({"V": eap_mgs.to_bytes()})  # TV

    return msg


# Only informative, can include a EAP message
def nas_dl_authentication_reject(ue: NRContext) -> FGMMAuthenticationReject:
    # EAP is optional (would be included later)
    msg = FGMMAuthenticationReject()
    return msg


def nas_dl_registration_accept(ue: NRContext) -> FGMMRegistrationAccept:
    # Has only a hand full of fields, that are mandatory
    # But we will follow the example trace

    msg = FGMMRegistrationAccept()
    from pycrate_mobile.TS24501_IE import FGSRegResult

    # - 5GMM Registration Accept (Type: 66)
    #     - 5GSRegResult: 1 (Registration Successful)
    regres = FGSRegResult()
    regres["Emergency"].set_val(0)
    regres["NSSAAPerformed"].set_val(0)
    regres["SMSAllowed"].set_val(0)
    regres["Value"].set_val(1)  # 3GPP Access granted

    msg["5GSRegResult"].set_val({"V": regres.to_bytes()})  # Registration Successful

    # - GUTI (Globally Unique Temporary Identifier):
    #   - "randomly generated" by the network based on the registration request

    guti = FGSIDGUTI()
    plmn = PLMN()
    plmn.encode(ue.rrc_context.static.plmn)

    guti["AMFRegionID"].set_val(ue.nas_context.amf_region_id)
    guti["AMFSetID"].set_val(ue.nas_context.amf_set_id)
    guti["AMFPtr"].set_val(ue.nas_context.amf_pointer)
    guti["5GTMSI"].set_val(ue.nas_context.tmsi)
    guti["PLMN"].set_val(plmn.to_bytes())

    msg["GUTI"].set_trans(False)
    msg["GUTI"].set_val({"V": guti.to_bytes()})

    # - TAI List (Tracking Area Identity)
    #     - The area, where the UE is allowed to move in
    #     - PLMN: 00f110,
    #     - TAC: 1
    #     - AMFRegionID, AMFSetID, AMFPtr: AMF Identity (can be random)
    # - AllowedNSSAI:
    #     - SNSSAI: 1 (Public service)
    #     - At least 1 must be present

    # PROBE PATCH (qemu integration): Type 0 (single PLMN, list of TACs) -- the
    # standard single-PLMN registration form the real modem validates as its
    # registered TAI (-> +C5GREG: 1).  Type 2 was ACCEPTED but left the TAI invalid
    # (tai[0]), so +C5GREG stayed 2 and the AP never fired AT+CGACT.
    tai_list = FGSPTAIList()
    tai_list["Type"].set_val(0)
    _sub = _PTAIList0()
    _sub["Num"].set_val(0)
    _sub["PLMN"].set_val(plmn.to_bytes())
    _sub["TACs"].set_val([ue.rrc_context.static.tac])
    tai_list["PTAI"].insert(0, _sub)
    # logger.debug(f"Tai List: {tai_list.show()}")

    # Insert finally
    msg["5GSTAIList"].set_trans(False)
    msg["5GSTAIList"].set_val({"V": tai_list.to_bytes()})

    # - AllowedNSSAI: Allow eMBB (Enhanced Mobile Broadband)

    allowed_nssai = NSSAI()
    l_snssai = L_SNSSAI()

    l_snssai["Len"].set_val(1)
    l_snssai["SNSSAI"] = {"SST": ue.rrc_context.static.snssai[0]}

    allowed_nssai.append(l_snssai)

    # PROBE PATCH (qemu integration): match the real network's Allowed NSSAI exactly
    # (two S-NSSAIs: SST=1/SD=0 and SST=1) instead of the single SST-only entry.
    msg["AllowedNSSAI"].set_trans(False)
    msg["AllowedNSSAI"].set_val({"V": bytes.fromhex("04010000000101")})

    nf = FGSNetFeat()
    nf.disable_from(0)
    # logger.debug(f"NetFeat: {nf.to_bytes()}")

    # - 5GSNetFeat:
    #   - Extra features of the network (just 0 all of them out for now)
    # nf = FGSNetFeat()
    # nf.disable_from(0)
    # msg["5GSNetFeat"].set_trans(False)
    # msg["5GSNetFeat"].set_val({"V": nf.to_bytes()})

    from pycrate_mobile.TS24501_IE import FGSMNetFeat

    # PROBE PATCH (qemu integration): IMS VoPS-3GPP = 1 (octet3 bit0), single byte --
    # matches the real network's Registration Accept (bs8: "ims_vops:1").  An all-zero
    # 5GSNetFeat left the modem's ngmm_handle_network_feature_ind un-fired, so the
    # initial-registration confirm (ngmm_handle_init_reg_cnf) never ran and NGMM stayed
    # in REGISTERED_INITIATED -> +C5GREG never reached 1.
    msg["5GSNetFeat"].set_trans(False)
    msg["5GSNetFeat"].set_val({"V": b"\x01"})

    # PROBE PATCH (qemu integration): the real network's Registration Accept carries a
    # PDU Session Status IE (0x50, all-zero) but NO T3512.  BaseSCOPE emitted T3512 and
    # omitted PDUSessStat -- match the golden so NGMM's post-RegAccept state (protect/
    # send-list tracking of the RegistrationComplete) matches.
    msg["PDUSessStat"].set_trans(False)
    msg["PDUSessStat"].set_val({"V": b"\x00\x00"})

    # - T3512: GPRS Timer 3
    #     - Unit: 5 (seconds)
    #     - Value: 9 (seconds)
    #     - Periodic Registration Update Timer
    # Some implementations need this, although it
    # is not necessary as per standard. So we add it
    # for now. The fuzzer would figure this out by it-
    # self, as more coverage is reached.

    from pycrate_mobile.TS24501_IE import GPRSTimer3

    t3512 = GPRSTimer3()
    t3512["Unit"].set_val(ue.nas_context.t3512_unit)  # 1 minute (60 s)
    t3512["Value"].set_val(ue.nas_context.t3512_value)  # 9 minutes
    # PROBE PATCH: the golden RegAccept has NO T3512 -> keep it out (set_trans True).
    msg["T3512"].set_trans(True)

    return msg


def nas_dl_registration_reject(ue: NRContext) -> FGMMRegistrationReject:
    msg = FGMMRegistrationReject()

    return msg


def nas_dl_dl_nas_transport(
    ue: NRContext, payload_container: bytes, payload_container_type: int = 1
) -> FGMMDLNASTransport:
    msg = FGMMDLNASTransport()

    msg["PayloadContainerType"].set_val({"V": payload_container_type})

    # Have to read the standard for this :')
    msg["PayloadContainer"].set_val({"V": payload_container})

    # Huh? => Have to re-check why this is even in MM
    _ = ue.nas_context.get_active_pdu_session()
    msg["PDUSessID"].set_trans(False)
    msg["PDUSessID"].set_val({"V": ue.nas_context.active_pdu_session})

    return msg


def nas_dl_mo_deregistration_accept(ue: NRContext) -> FGMMMODeregistrationAccept:
    msg = FGMMMODeregistrationAccept()
    # No fields can be set here
    return msg


def nas_dl_mt_deregistration_request(ue: NRContext) -> FGMMMTDeregistrationRequest:
    # Oriented at the defaults, that are set in open5gs
    msg = FGMMMTDeregistrationRequest()

    dereg_type = DeregistrationType()
    dereg_type["SwitchOff"].set_val(0)  # 0 = Normal deregistration
    dereg_type["ReregistrationRequired"].set_val(1)  # 1 = Re-registration required
    dereg_type["AccessType"].set_val(1)  # 1 = 3GPP access

    msg["DeregistrationType"].set_trans(False)
    msg["DeregistrationType"].set_val({"V": dereg_type.get_val()})

    return msg


def nas_dl_service_accept(ue: NRContext) -> FGMMServiceAccept:
    msg = FGMMServiceAccept()
    # Skip PDU session status and PDU Session Reactivation Status
    # they can be autogenerated (and are optional)

    return msg


def nas_dl_service_reject(ue: NRContext) -> FGMMServiceReject:
    msg = FGMMServiceReject()
    # Skip PDU session status

    msg["5GMMCause"].set_val({"V": 3})  # 3 = Illegal UE (but arbitrary)

    return msg


def nas_dl_configuration_update_command(
    ue: NRContext,
) -> FGMMConfigurationUpdateCommand:
    msg = FGMMConfigurationUpdateCommand()

    # Configuration Update Indication
    # - Not set, but interesting for acking and requesting registration
    # PROBE PATCH (qemu integration): set the acknowledgement-requested bit so the
    # UE replies with a ConfigurationUpdateComplete instead of nothing (EPSILON).
    msg["ConfigUpdateInd"].set_trans(False)
    # TS 24.501 9.11.3.18: value bit1 (LSB, =1) = ACK (acknowledgement requested);
    # bit2 (=2) = RED (registration requested).  The old set_val(2) set RED, NOT ACK, so
    # the modem's ngmm_cfg_upd_cmd_hdlr took the no-reply branch (straight to
    # ngmm_cfg_com_tx_success/action_after_send, never ngmm_send_protect_data_to_nrup) ->
    # no ConfigurationUpdateComplete -> the RegistrationComplete's pipelined transmit-confirm
    # never fired -> NGMM stuck in REGISTERED_INITIATED (no +C5GREG:1).  Golden harness2
    # build_configuration_update_command emits 0xD1 (ACK=1).  Set ACK, not RED.
    msg["ConfigUpdateInd"]["V"].set_val(1)   # value 1 = ACK bit (acknowledgement requested)

    # 5G-GUTI
    # Set a new GUTI (can be arbitrarily decided)
    # - Not set for now to have it working

    # Full Name (NetFullName)
    from pycrate_mobile.TS24008_IE import (
        TimeZone,
        NetworkName,
        CODTYPE_7B,
        TimeZoneTime,
        DLSavingTime,
    )

    # - NetFullName: From our example
    # - Name: 004f00700065006e003500470053 (hex encoded: Open5GS)

    netfullname = NetworkName()
    netfullname["Name"].set_val(ue.nas_context.network_name_long.encode("ascii"))
    netfullname["Coding"].set_val(CODTYPE_7B)  # 0 = 7 bit encoding (ASCII)
    netfullname["AddCountryInitials"].set_val(1)  # UE sets Country initials

    netshortname = NetworkName()
    netshortname["Name"].set_val(ue.nas_context.network_name_short.encode("ascii"))
    netshortname["Coding"].set_val(CODTYPE_7B)
    netshortname["AddCountryInitials"].set_val(1)

    # Set the full and short name
    msg["NetFullName"].set_trans(False)
    msg["NetShortName"].set_trans(False)
    msg["NetFullName"].set_val({"V": netfullname.to_bytes()})
    msg["NetShortName"].set_val({"V": netshortname.to_bytes()})

    # Local Time Zone
    # (UTC) (first part, sign, second part UTC+0) -> where we are
    tz = TimeZone()
    tz.encode(+1)
    msg["LocalTimeZone"].set_trans(False)
    msg["LocalTimeZone"].set_val({"V": tz.to_bytes()})

    # Universal Time and Time Zone
    uttz = TimeZoneTime()

    # Get a struct_time object from current time
    # - UnivTimeAndTimeZone: 2024, 11, 28, 08, 14, 06 UTC+0
    curr = struct_time((2025, 2, 27, 13, 35, 15, 3, 58, 0))  # 9 required elements
    uttz.encode(curr)

    msg["UnivTimeAndTimeZone"].set_trans(False)
    msg["UnivTimeAndTimeZone"].set_val({"V": uttz.to_bytes()})

    # Daylight Saving Time
    # - DLSavingTime: 0 ("Sommerzeit")
    dst = DLSavingTime()
    dst["Value"].set_val(0)
    msg["DLSavingTime"].set_trans(False)
    msg["DLSavingTime"].set_val({"V": dst.to_bytes()})

    return msg


def nas_dl_identity_request(ue: NRContext) -> FGMMIdentityRequest:
    # There is only one field
    msg = FGMMIdentityRequest()

    msg["5GSIDType"]["V"].set_val(1)

    return msg


def nas_dl_notification(ue: NRContext) -> FGMMNotification:
    msg = FGMMNotification()

    # Ask for initiating service request via 3GPP access type
    from pycrate_mobile.TS24501_IE import AccessType

    at = AccessType(val={"Value": 1})
    msg["AccessType"].set_val([at.get_val()])

    return msg


def nas_dl_security_mode_command(ue: NRContext) -> FGMMSecurityModeCommand:
    from pycrate_mobile.TS24008_IE import IMEISVReq

    msg = FGMMSecurityModeCommand()

    # - NASSecAlgo: NAS Security Algorithm
    #     - CiphAlgo: 0 (No encryption)
    #     - IntegAlgo: 2 (IA2_128)
    # --> But we use what we just got from the UE
    # --> Or our preferred choice, if the UE didnt tell us
    nas_sec_algo = NASSecAlgo(
        val={
            "CiphAlgo": ue.nas_context.selected_security_ciph_algo
            if ue.nas_context.is_auth
            else ue.nas_context.preferred_ciph_algo,
            "IntegAlgo": ue.nas_context.selected_security_int_algo
            if ue.nas_context.is_auth
            else ue.nas_context.preferred_int_algo,
        }
    )
    msg["NASSecAlgo"].set_trans(False)
    msg["NASSecAlgo"].set_val({"V": nas_sec_algo.to_bytes()})

    # - NAS_KSI: NAS Key Set Identifier
    #     - TSC: 0 (5G native security context)
    #     - Value: the NAS key set identifier **from before**
    ksi = NAS_KSI(
        val={"TSC": ue.nas_context.tsc, "Value": ue.nas_context.key_set_identifier}
    )
    msg["NAS_KSI"].set_val([ksi.get_val()])

    # - UESecCap: UE Security Capabilities
    #     - L: 4 (Length)
    #     - V: 32 bits ---> Replayed UE's security capabilities (MUST MATCH!)

    # -> Translate the capabilities to a 0 1 array
    sec_cap = UESecCap()
    cap_arr = ue.nas_context.supported_security_algos
    sec_cap.set_val(cap_arr)

    msg["UESecCap"].set_trans(False)
    msg["UESecCap"].set_val({"V": sec_cap.to_bytes()})

    # - IMEISVReq: IMEI and Software Version Request
    #     - T: 14
    #     - IMEISVReq:
    #         - Value: 1 (Explicitly request the IMEI and Software Version)
    svreq = IMEISVReq()
    svreq.set_val({"Value": 1})
    msg["IMEISVReq"].set_trans(False)
    msg["IMEISVReq"].set_val({"V": svreq.get_val()})

    # - Add5GSecInfo: Additional 5G Security Information
    #     - RINMR bit set to "Retransmission of the initial NAS message requested" (can be both 0 or 1)
    #     - Horizontal derivation parameter (HDP) (octet 3, bit 1)
    #         - 0: K_AMF derivation is not required
    #         - 1: KAMF derivation is required
    #         - I did not understand this, so let's set it to 0 for now.
    sec_info = Add5GSecInfo(val={"RINMR": 1, "HDP": 0})
    msg["Add5GSecInfo"].set_trans(False)
    msg["Add5GSecInfo"].set_val({"V": sec_info.to_bytes()})

    return msg


def nas_dl_5gmm_status(ue: NRContext) -> FGMMStatus:
    msg = FGMMStatus()

    # Randomly inject error

    from pycrate_mobile.TS24501_IE import FGMMCause

    cause = FGMMCause(val=3)
    msg["5GMMCause"].set_val({"V": cause.get_val()})  # 3 = Illegal UE (but arbitrary)

    return msg


def nas_dl_network_slice_specific_auth_command(
    ue: NRContext,
) -> FGMMNetworkSliceSpecAuthCommand:
    msg = FGMMNetworkSliceSpecAuthCommand()

    # The EAP request that STARTS the NSSAA exchange.  Must be set explicitly: EAPMsg is
    # mandatory here, and pycrate's untouched default encodes as 00 00 0000 00 -- code 0 is
    # not a defined EAP code and Len=0 contradicts the 5-byte body, so the packet does not
    # decode.  That cost us more than realism: eap.py locates the container with
    # parse_NAS5G() + _find(msg, "EAP"), which finds nothing in an undecodable packet, so
    # this message reached the modem byte-identical to the seed on every exec (measured:
    # 0/30 mutations vs 19/30 for the Result, whose EAP is well-formed).
    from pycrate_crypto.EAP import EAP, EAPPacketCode

    # EAP-Request/Identity -- what a real AAA sends first.  Built by decoding the wire form
    # rather than field-by-field like the Result below: EAP's Data is an Alt selected on Code,
    # and for a Request it resolves to a structured Req (Type + Data), not the plain Buf that
    # Success gets -- so the Result's `set_val(b"")` idiom raises here ("vals type is bytes,
    # expecting None, tuple, list or dict").  from_bytes() sidesteps the Alt and doubles as a
    # check that the packet we ship is one pycrate can parse back.
    eap_msg = EAP()
    eap_msg.from_bytes(
        bytes(
            [
                EAPPacketCode.Request.value,
                1,  # Ident, arbitrary
                0x00,
                0x05,  # Len: 4-byte header + the Type byte
                0x01,  # Type = Identity
            ]
        )
    )

    msg["EAPMsg"].set_trans(False)
    msg["EAPMsg"].set_val({"V": eap_msg.to_bytes()})

    from pycrate_mobile.TS24501_IE import SNSSAI

    # Ask for additional authentication for slice
    snssai = SNSSAI()
    snssai.set_val({"SST": 1, "SD": 0})
    snssai["SST"].set_trans(False)
    snssai["SD"].set_trans(False)

    msg["SNSSAI"].set_trans(False)
    msg["SNSSAI"].set_val({"V": snssai.to_bytes()})

    return msg


def nas_dl_network_slice_specific_auth_result(
    ue: NRContext,
) -> FGMMNetworkSliceSpecAuthResult:
    msg = FGMMNetworkSliceSpecAuthResult()

    # Result is encoded in EAP Message
    # - EAP Message: Success
    from pycrate_crypto.EAP import EAP, EAPPacketCode

    eap_mgs = EAP()
    eap_mgs["Code"].set_val(EAPPacketCode.Success.value)  # Success
    eap_mgs["Ident"].set_val(1)  # Arbitrary
    eap_mgs["Len"].set_val(4)  # Arbitrary (well yes, but actually segfault)
    eap_mgs["Data"].set_val(b"")  # Arbitrary (upon code success)

    msg["EAPMsg"].set_trans(False)
    msg["EAPMsg"].set_val({"V": eap_mgs.to_bytes()})

    from pycrate_mobile.TS24501_IE import SNSSAI

    # SNSSAI - Slices ID
    snssai = SNSSAI()
    snssai.set_val({"SST": 1, "SD": 0})
    snssai["SST"].set_trans(False)
    snssai["SD"].set_trans(False)

    msg["SNSSAI"].set_val({"V": snssai.to_bytes()})

    return msg


class NASHdrType(IntEnum):
    SEC = 0
    PLAIN = 1


class SecHdr(IntEnum):
    NONE = 0
    INTEGRITY = 1
    INTEGRITY_CIPHER = 2
    INTEGRITY_NEW = 3
    INTEGRITY_CIPHER_NEW = 4


# Message type to whether or not the message is security protected
# NASHdrType.PLAIN, x == NASHdrType.SEC, SEC.NONE
# We can simplify it by using a single enum
# sec_prot_map = {
#     "AuthenticationRequest": (NASHdrType.PLAIN, 0),
#     "AuthenticationResult": (NASHdrType.PLAIN, 0),
#     "AuthenticationReject": (NASHdrType.PLAIN, 0),
#     "RegistrationAccept": (NASHdrType.SEC, SecHdr.INTEGRITY_CIPHER),
#     "RegistrationReject": (NASHdrType.PLAIN, 0),  # Usually not, if pre-auth fails
#     "DLNASTransport": (NASHdrType.SEC, SecHdr.INTEGRITY_CIPHER),
#     # NOTE: Let's hope this does not work :joy:
#     "DeRegistrationAccept": (NASHdrType.PLAIN, 0),
#     "DeRegistrationRequest": (NASHdrType.SEC, SecHdr.INTEGRITY_CIPHER),
#     "ServiceAccept": (NASHdrType.SEC, SecHdr.INTEGRITY_CIPHER),
#     "ServiceReject": (NASHdrType.SEC, SecHdr.INTEGRITY_CIPHER),
#     "ConfigurationUpdateCommand": (NASHdrType.SEC, SecHdr.INTEGRITY_CIPHER),
#     "IdentityRequest": (NASHdrType.SEC, SecHdr.INTEGRITY_CIPHER),
#     "Notification": (NASHdrType.SEC, SecHdr.INTEGRITY_CIPHER),
#     "SecurityModeCommand": (NASHdrType.SEC, SecHdr.INTEGRITY_NEW),  # New ctx est
#     "NetworkSliceSpecificAuthCommand": (NASHdrType.SEC, SecHdr.INTEGRITY_CIPHER),
#     "NetworkSliceSpecificAuthResult": (NASHdrType.SEC, SecHdr.INTEGRITY_CIPHER),
#     "5GMMStatus": (NASHdrType.PLAIN, 0),  # Also possible
# }

# 4.4.5
# Ciphering is never applied directly to 5GSM messages,
# but to the 5GMM message in which the 5GSM message is included.


def gen_nas_mm(ue: NRContext, msg_type_w_sec: str, payload_container: bytes) -> Tuple[bytes, dict]:
    # The following packets are nested w/ NASContainer (*: relevant):
    # - RegistrationRequest (65)
    # - ServiceRequest (76)
    # - ControlPlaneServiceRequest (79)
    # - SecurityModeComplete (94)
    # --> NONE: All of them are Uplink!

    # The following packets are nested w/ PayloadContainer (*: relevant):
    # - RegistrationRequest (65)
    # - ControlPlaneServiceRequest (79)
    # - DLNAS (*)
    # - ULNAS
    # --> Only DLNAS is Downlink!

    # The last char is the SecHdrType (0-4)
    msg_type = msg_type_w_sec[:-1]
    sec_hdr = int(msg_type_w_sec[-1])

    if msg_type == "AuthenticationRequest":
        msg = nas_dl_authentication_request(ue)
    elif msg_type == "AuthenticationResult":
        msg = nas_dl_authentication_result(ue)
    elif msg_type == "AuthenticationReject":
        msg = nas_dl_authentication_reject(ue)
    elif msg_type == "RegistrationAccept":
        msg = nas_dl_registration_accept(ue)
    elif msg_type == "RegistrationReject":
        msg = nas_dl_registration_reject(ue)
    elif msg_type == "DLNASTransport":
        msg = nas_dl_dl_nas_transport(ue, payload_container)
    elif msg_type == "DeRegistrationAccept":
        msg = nas_dl_mo_deregistration_accept(ue)
    elif msg_type == "DeRegistrationRequest":
        msg = nas_dl_mt_deregistration_request(ue)
    elif msg_type == "ServiceAccept":
        msg = nas_dl_service_accept(ue)
    elif msg_type == "ServiceReject":
        msg = nas_dl_service_reject(ue)
    elif msg_type == "ConfigurationUpdateCommand":
        msg = nas_dl_configuration_update_command(ue)
    elif msg_type == "IdentityRequest":
        msg = nas_dl_identity_request(ue)
    elif msg_type == "Notification":
        msg = nas_dl_notification(ue)
    elif msg_type == "SecurityModeCommand":
        msg = nas_dl_security_mode_command(ue)
    elif msg_type == "NetworkSliceSpecificAuthCommand":
        msg = nas_dl_network_slice_specific_auth_command(ue)
    elif msg_type == "NetworkSliceSpecificAuthResult":
        msg = nas_dl_network_slice_specific_auth_result(ue)
    elif msg_type == "5GMMStatus":
        msg = nas_dl_5gmm_status(ue)
    elif msg_type == "Wrap":
        msg = payload_container

    if sec_hdr > 0 and sec_hdr < 5:
        msgb, struct = nas_security_encode(ue, msg, sec_hdr)
        # print(f"our structure before fixing: {struct}")
        # Match the correct header type without wrapping again
        struct.replace(struct[3], msg)
        # print(f"our structure after fixing: {struct}")
    elif sec_hdr == 0:
        struct = msg
        msgb = nas_plain_encode(ue, msg)
    else:
        raise ValueError("Invalid NAS header type")

    # Return the bytes
    return msgb, struct
