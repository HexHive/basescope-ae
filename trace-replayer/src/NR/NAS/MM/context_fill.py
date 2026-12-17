from context.nrue import NRContext
from pycrate_mobile.TS24501_FGMM import (
    FGMMAuthenticationReject,
    FGMMAuthenticationRequest,
    FGMMAuthenticationResult,
    FGMMConfigurationUpdateCommand,
    FGMMDLNASTransport,
    FGMMIdentityRequest,
    FGMMMODeregistrationAccept,
    FGMMMTDeregistrationRequest,
    FGMMNetworkSliceSpecAuthCommand,
    FGMMNetworkSliceSpecAuthResult,
    FGMMNotification,
    FGMMRegistrationAccept,
    FGMMRegistrationReject,
    FGMMSecurityModeCommand,
    FGMMServiceAccept,
    FGMMServiceReject,
    FGMMStatus,
    FGMMSecProtNASMessage,
)
from pycrate_mobile.TS24501_IE import (
    NASSecAlgo,
    UESecCap,
    NAS_KSI,
    FGSIDGUTI,
    PLMN,
    NSSAI,
    L_SNSSAI,
    FGSPTAIList,
    FGSTAI,
    _PTAIList2,
    DeregistrationType,
)
from pycrate_crypto.EAP import EAP, EAPPacketCode
from config.log_cfg import logger
from pycrate_mobile.NAS5G import parse_NAS5G

from NR.NAS.encoder import nas_plain_encode, nas_security_encode


def nas_dl_fill_authentication_request(
    ue: NRContext, msg: FGMMAuthenticationRequest, kw: dict
) -> FGMMAuthenticationRequest:
    if not kw["mod_any"]:
        return msg

    # Use mod eap context
    if kw["mod_eap"] and False and False:
        # TODO: Fill out eap, for now it is an empty container still
        eap_mgs = EAP()
        eap_mgs["Code"].set_val(EAPPacketCode.Request.value)  # Request
        eap_mgs["Ident"].set_val(1)  # Arbitrary
        eap_mgs["Len"].set_val(4)  # Arbitrary (well yes, but actually segfault)
        # eap_mgs["Data"].set_val({"V": b""})  # Arbitrary

        msg["EAPMsg"].set_trans(False)
        msg["EAPMsg"].set_val(None)  # TV
        msg["EAPMsg"].set_val({"T": 0x78, "V": eap_mgs.to_bytes()})  # TV

    # Use authentication context
    if kw["mod_auth"]:
        # Must not set T for mandatory ones :)
        msg["NAS_KSI"].set_val(None)
        msg["NAS_KSI"].set_val([[0, ue.nas_context.key_set_identifier]])
        msg["ABBA"].set_val({"V": ue.nas_context.abba})

        # Rand is optional due to EAP auth
        msg["RAND"].set_trans(False)
        msg["RAND"].set_val(None)  # TV
        msg["RAND"].set_val({"T": 0x21, "V": (ue.nas_context.rand)})  # TV

        msg["AUTN"].set_trans(False)
        old_autn = msg["AUTN"].get_val()
        msg["AUTN"].set_val(None)
        msg["AUTN"].set_val(
            {
                "T": old_autn[0],
                "L": old_autn[1],
                "V": [
                    (ue.nas_context.autn_seq_xor_ak),
                    (ue.nas_context.autn_amf),
                    (ue.nas_context.autn_mac),
                ]
            }
        )

    return msg


def nas_dl_fill_authentication_result(
    ue: NRContext, msg: FGMMAuthenticationResult, kw: dict
) -> FGMMAuthenticationResult:
    if not kw["mod_any"]:
        return msg

    if kw["mod_auth"]:
        msg["NAS_KSI"].set_val(None)  # TSC, VALUE
        msg["NAS_KSI"].set_val([[0, ue.nas_context.key_set_identifier]])  # TSC, VALUE
        msg["ABBA"].set_val(None)  # TV
        msg["ABBA"].set_val({"V": ue.nas_context.abba})  # TV

    if kw["mod_eap"] and False and False:
        # TODO: Use the message builder in src/EAP
        eap_mgs = EAP()
        eap_mgs["Code"].set_val(EAPPacketCode.Failure.value)  # Response
        eap_mgs["Ident"].set_val(1)  # Arbitrary
        eap_mgs["Len"].set_val(4)  # Arbitrary !! # NOTE: Heap Overflow on UERANSIM
        eap_mgs["Data"].set_val(b"")  # Arbitrary

        msg["EAPMsg"].set_trans(False)
        msg["EAPMsg"].set_val(None)  # TV
        msg["EAPMsg"].set_val({"T": 0x78, "V": eap_mgs.to_bytes()})  # TV

    return msg


def nas_dl_fill_authentication_reject(
    ue: NRContext, msg: FGMMAuthenticationReject, kw: dict
) -> FGMMAuthenticationReject:
    if not kw["mod_any"]:
        return msg

    if kw["mod_eap"] and False and False:
        # TODO: Use the message builder in src/EAP
        eap_mgs = EAP()
        eap_mgs["Code"].set_val(EAPPacketCode.Failure.value)  # Response
        eap_mgs["Ident"].set_val(1)  # Arbitrary
        eap_mgs["Len"].set_val(4)  # Arbitrary
        eap_mgs["Data"].set_val(b"")  # Arbitrary

        msg["EAPMsg"].set_trans(False)
        msg["EAPMsg"].set_val(None)
        msg["EAPMsg"].set_val({"T": 0x78, "V": eap_mgs.to_bytes()})  # TV

    return msg


def nas_dl_fill_registration_accept(
    ue: NRContext, msg: FGMMRegistrationAccept, kw: dict
) -> FGMMRegistrationAccept:
    if not kw["mod_any"]:
        return msg

    # Registration information
    # Containing:
    # - GUTI (Globally unique temp identifier)
    # - TAI (tracking area id)
    # - NSSAI (slicing)
    if kw["mod_reg"]:
        # GUTI
        plmn = PLMN()
        plmn.encode(ue.rrc_context.static.plmn)

        guti_dict = {
            "AMFRegionID": ue.nas_context.amf_region_id,
            "AMFSetID": ue.nas_context.amf_set_id,
            "AMFPtr": ue.nas_context.amf_pointer,
            "5GTMSI": ue.nas_context.tmsi,
            "PLMN": plmn.to_bytes(),
            "Type": 2, # 5G-GUTI
        }

        if not msg["GUTI"].get_trans():
            msg["GUTI"].set_trans(False)

            # If the fuzzer destroyed the field
            if "5GSID" in msg["GUTI"]._by_name:
                # Resetting keeps us with the type here (OK)
                msg["GUTI"]["5GSID"].set_val(None)
                msg["GUTI"]["5GSID"].set_val(guti_dict)

        # TAI
        tai_list = FGSPTAIList()
        tai_list["Type"].set_val(2)  # 2 = different PLMNs

        tai = FGSTAI()
        tai["PLMN"].set_val(plmn.to_bytes())
        tai["TAC"].set_val(ue.rrc_context.static.tac)
        tai_list2 = _PTAIList2()
        tai_list2["TAIs"].append(tai)
        tai_list["PTAI"].insert(2, tai_list2)

        msg["5GSTAIList"].set_trans(False)
        # Get the old one first
        new_tai_list = msg["5GSTAIList"].get_val()
        serial_tai_list = tai_list.to_bytes()
        new_tai_list[1] = len(serial_tai_list)
        new_tai_list[2] = serial_tai_list

        # Overwrite with our information
        msg["5GSTAIList"].set_val(None)
        msg["5GSTAIList"].set_val(new_tai_list)

        # eMBB NSSAI
        allowed_nssai = NSSAI()
        l_snssai = L_SNSSAI()

        l_snssai["Len"].set_val(1)
        l_snssai["SNSSAI"] = {"SST": ue.rrc_context.static.snssai[0]}

        allowed_nssai.append(l_snssai)

        msg["AllowedNSSAI"].set_trans(False)
        # Get the old NSSAI first, then fill it with our own ctx
        new_nssai = msg["AllowedNSSAI"].get_val()
        serial_nssai = allowed_nssai.to_bytes()
        new_nssai[1] = len(serial_nssai)
        new_nssai[2] = serial_nssai
        # Set the new one (first reset)
        msg["AllowedNSSAI"].set_val(None)
        msg["AllowedNSSAI"].set_val(new_nssai)

    return msg


def nas_dl_fill_registration_reject(
    ue: NRContext, msg: FGMMRegistrationReject, kw: dict
) -> FGMMRegistrationReject:
    if not kw["mod_any"]:
        return msg

    if kw["mod_eap"] and False and False:
        # TODO: Use the message builder in src/EAP
        eap_mgs = EAP()
        eap_mgs["Code"].set_val(EAPPacketCode.Failure.value)  # Response
        eap_mgs["Ident"].set_val(1)  # Arbitrary
        eap_mgs["Len"].set_val(4)  # Arbitrary
        eap_mgs["Data"].set_val(b"")  # Arbitrary

        msg["EAPMsg"].set_trans(False)
        msg["EAPMsg"].set_val(None)  # TV
        msg["EAPMsg"].set_val({"T": 0x78, "V": eap_mgs.to_bytes()})  # TV

    return msg


def nas_dl_fill_dl_nas_transport(
    ue: NRContext, msg: FGMMDLNASTransport, kw: dict
) -> FGMMDLNASTransport:
    if not kw["mod_any"]:
        return msg

    # Get a PDU session if not here already
    _ = ue.nas_context.get_active_pdu_session()
    msg["PDUSessID"].set_trans(False)
    # We change the IE not the entire field (OK)
    msg["PDUSessID"]["PDUSessID"].set_val(None)
    msg["PDUSessID"]["PDUSessID"].set_val(ue.nas_context.active_pdu_session)

    return msg


def nas_dl_fill_mo_deregistration_accept(
    ue: NRContext, msg: FGMMMODeregistrationAccept, kw: dict
) -> FGMMMODeregistrationAccept:
    # No context specific fields can be set here. Done.
    return msg


def nas_dl_fill_mt_deregistration_request(
    ue: NRContext, msg: FGMMMTDeregistrationRequest, kw: dict
) -> FGMMMTDeregistrationRequest:
    if not kw["mod_any"]:
        return msg

    if kw["mod_dereg"]:
        dereg_type = DeregistrationType()
        dereg_type["SwitchOff"].set_val(0)  # 0 = Normal deregistration
        dereg_type["ReregistrationRequired"].set_val(1)  # 1 = Re-registration required
        dereg_type["AccessType"].set_val(1)  # 1 = 3GPP access

        msg["DeregistrationType"].set_trans(False)
        # it is a mandatory IE, so its good (OK)
        msg["DeregistrationType"].set_val(None)
        msg["DeregistrationType"].set_val({"V": dereg_type.get_val()})

    return msg


def nas_dl_fill_service_accept(
    ue: NRContext, msg: FGMMServiceAccept, kw: dict
) -> FGMMServiceAccept:
    if not kw["mod_any"]:
        return msg

    if kw["mod_eap"] and False and False:
        # TODO: Use the message builder in src/EAP
        eap_mgs = EAP()
        eap_mgs["Code"].set_val(EAPPacketCode.Failure.value)  # Response
        eap_mgs["Ident"].set_val(1)  # Arbitrary
        eap_mgs["Len"].set_val(4)  # Arbitrary
        eap_mgs["Data"].set_val(b"")  # Arbitrary

        msg["EAPMsg"].set_trans(False)
        msg["EAPMsg"].set_val(None)  # TV
        msg["EAPMsg"].set_val({"T": 0x78, "V": eap_mgs.to_bytes()})  # TV

    return msg


def nas_dl_fill_service_reject(
    ue: NRContext, msg: FGMMServiceReject, kw: dict
) -> FGMMServiceReject:
    if not kw["mod_any"]:
        return msg

    if kw["mod_eap"] and False and False:
        # TODO: Use the message builder in src/EAP
        eap_mgs = EAP()
        eap_mgs["Code"].set_val(EAPPacketCode.Failure.value)  # Response
        eap_mgs["Ident"].set_val(1)  # Arbitrary
        eap_mgs["Len"].set_val(4)  # Arbitrary
        eap_mgs["Data"].set_val(b"")  # Arbitrary

        msg["EAPMsg"].set_trans(False)
        msg["EAPMsg"].set_val(None)  # TV
        msg["EAPMsg"].set_val({"T": 0x78, "V": eap_mgs.to_bytes()})  # TV

    return msg


def nas_dl_fill_configuration_update_command(
    ue: NRContext, msg: FGMMConfigurationUpdateCommand, kw: dict
) -> FGMMConfigurationUpdateCommand:
    # This message contains fields that are configurable, but not
    # necessarily "relevant ones". So for now, let's not constrain
    # them.
    return msg


def nas_dl_fill_identity_request(
    ue: NRContext, msg: FGMMIdentityRequest, kw: dict
) -> FGMMIdentityRequest:
    # Requesting should not constrain us. Done.
    return msg


def nas_dl_fill_notification(
    ue: NRContext, msg: FGMMNotification, kw: dict
) -> FGMMNotification:
    # Requesting should not constrain us. Done.
    return msg


def nas_dl_fill_security_mode_command(
    ue: NRContext, msg: FGMMSecurityModeCommand, kw: dict
) -> FGMMSecurityModeCommand:
    if not kw["mod_any"]:
        return msg

    if kw["mod_auth"]:
        # Set algorithms
        nas_sec_algo = NASSecAlgo(
            val={
                "CiphAlgo": ue.nas_context.selected_security_ciph_algo,
                "IntegAlgo": ue.nas_context.selected_security_int_algo,
            }
        )
        msg["NASSecAlgo"].set_trans(False)
        msg["NASSecAlgo"].set_val([nas_sec_algo.get_val()])

        ksi = NAS_KSI(
            val={"TSC": ue.nas_context.tsc, "Value": ue.nas_context.key_set_identifier}
        )
        # It is mandatory (OK)
        msg["NAS_KSI"].set_val(None)
        msg["NAS_KSI"].set_val([ksi.get_val()])

        # Replay must match for correct behavior
        sec_cap = UESecCap()
        cap_arr = ue.nas_context.supported_security_algos
        sec_cap.set_val(cap_arr)

        msg["UESecCap"].set_trans(False)
        # It is mandatory (OK)
        msg["UESecCap"].set_val(None)
        msg["UESecCap"].set_val({"V": sec_cap.to_bytes()})

    return msg


def nas_dl_fill_network_slice_specific_auth_command(
    ue: NRContext, msg: FGMMNetworkSliceSpecAuthCommand, kw: dict
) -> FGMMNetworkSliceSpecAuthCommand:
    if not kw["mod_any"]:
        return msg

    if kw["mod_eap"] and False:
        # TODO: Eap
        eap_mgs = EAP()
        eap_mgs["Code"].set_val(EAPPacketCode.Success.value)  # Success
        eap_mgs["Ident"].set_val(1)  # Arbitrary
        eap_mgs["Len"].set_val(4)  # Arbitrary (well yes, but actually segfault)
        eap_mgs["Data"].set_val(b"")  # Arbitrary (upon code success)

        msg["EAPMsg"].set_trans(False)
        msg["EAPMsg"].set_val(None)
        msg["EAPMsg"].set_val({"T": 0x78, "V": eap_mgs.to_bytes()})  # TV

    return msg


def nas_dl_fill_network_slice_specific_auth_result(
    ue: NRContext, msg: FGMMNetworkSliceSpecAuthResult, kw: dict
) -> FGMMNetworkSliceSpecAuthResult:
    # No security context specific message field
    return msg


def nas_dl_fill_5gmm_status(ue: NRContext, msg: FGMMStatus, kw: dict) -> FGMMStatus:
    # No security context specific message field
    return msg


nas_dl_fillers = {
    FGMMAuthenticationReject: nas_dl_fill_authentication_reject,
    FGMMAuthenticationRequest: nas_dl_fill_authentication_request,
    FGMMAuthenticationResult: nas_dl_fill_authentication_result,
    FGMMRegistrationAccept: nas_dl_fill_registration_accept,
    FGMMRegistrationReject: nas_dl_fill_registration_reject,
    FGMMDLNASTransport: nas_dl_fill_dl_nas_transport,
    FGMMMODeregistrationAccept: nas_dl_fill_mo_deregistration_accept,
    FGMMMTDeregistrationRequest: nas_dl_fill_mt_deregistration_request,
    FGMMServiceAccept: nas_dl_fill_service_accept,
    FGMMServiceReject: nas_dl_fill_service_reject,
    FGMMConfigurationUpdateCommand: nas_dl_fill_configuration_update_command,
    FGMMIdentityRequest: nas_dl_fill_identity_request,
    FGMMNotification: nas_dl_fill_notification,
    FGMMSecurityModeCommand: nas_dl_fill_security_mode_command,
    FGMMNetworkSliceSpecAuthCommand: nas_dl_fill_network_slice_specific_auth_command,
    FGMMNetworkSliceSpecAuthResult: nas_dl_fill_network_slice_specific_auth_result,
    FGMMStatus: nas_dl_fill_5gmm_status,
}


def fill_nas_mm(ue: NRContext, nas_mm_payload: bytes, **kw):
    # kw: dict for considering NAS MM message filling
    # assuming that we have a working packet already
    # Prerequisite:
    #   - The message is given unencrypted (i.e. no crypto
    #     context is available.

    # Steps:
    # 1. parse & change fields
    #   - possibly add missing fields
    #   - or otherwise replace them
    # 2. put the message back together

    # Use the default parser, since it works for our purposes, as we
    # dont need any context
    msg, ec = parse_NAS5G(nas_mm_payload, inner=True, null_cipher=True)
    sec_hdr = 0
    # print(f"WE PARSED AND GOT: {msg}")

    if isinstance(msg, FGMMSecProtNASMessage):
        sec_hdr = msg["5GMMHeaderSec"]["SecHdr"].get_val()
        msg = msg[3]

    filler = nas_dl_fillers.get(type(msg), None)

    if filler == None:
        # print(f"Could not get handler {nas_mm_payload}: {msg}, {ec}")
        raise ValueError("No handler for NAS MM")

    # Fill and return
    return filler(ue, msg, kw), sec_hdr


def plug_sm_and_encrypt(ue: NRContext, nas_mm_message, nas_sm_message, sec_hdr):

    # Only DLNASTransport has to wrap the SM message
    if type(nas_mm_message) == FGMMDLNASTransport and nas_sm_message != b"":
        # mandatory (OK)
        nas_mm_message["PayloadContainerType"].set_val(None)
        nas_mm_message["PayloadContainerType"].set_val({"V": 1})
        # Must set length manually
        if not type(nas_sm_message) == bytes:
            serial_sm = nas_sm_message.to_bytes()
        else:
            serial_sm = nas_sm_message
        nas_mm_message["PayloadContainer"].set_val({"V": serial_sm, "L": len(serial_sm)})
    elif type(nas_mm_message) == FGMMDLNASTransport and len(nas_sm_message) == 0:
        raise ValueError("Filling empty DL NAS Transport for SM PDU session!")

    # Finally encrypt using the right header, given by the fuzzer
    msg = None
    structure = nas_mm_message
    if sec_hdr > 0 and sec_hdr < 5:
        msg, structure = nas_security_encode(ue, nas_mm_message, sec_hdr)

        # Mirror the plaintext message into the structure packet
        # print(f"our structure before fixing: {structure}")
        structure.replace(structure[3], nas_mm_message)
        # print(f"our structure after fixing: {structure}")

    elif sec_hdr == 0:
        msg = nas_plain_encode(ue, nas_mm_message)
        structure = nas_mm_message
    else:
        # Setting invalid types should be allowed
        msg = nas_plain_encode(ue, nas_mm_message)
        structure = nas_mm_message
        # raise ValueError(f"Invalid NAS header type {sec_hdr}")

    # Done, return bytes
    return msg, structure
