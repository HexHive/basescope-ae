"""
Handlers for RRC messages

Source for RRC Messages: TS 38.331 V16.14.0 (2023-09)
Online: https://www.nrexplained.com/rrc/ge0
"""

import json
from context.nrue import *
from pycrate_asn1rt.utils import *
from pycrate_asn1rt.asnobj import ASN1Obj
from pycrate_asn1dir import RRCNR

from NR.NAS.decoder import nas_sdu
from config.log_cfg import logger

# NOTE: RACH, PRACH, and PDCCH are not handled here
# They are handled in the PHY layer, and are not part of the RRC
# They are not relevant for the RRC state machine, nor security


def handle_ul_rrc(ue: NRContext, msg_pl: bytes, rrc_msg_type: int):
    # Dispatch to the correct handler
    if rrc_msg_type == 5:
        msg = RRCNR.NR_RRC_Definitions.UL_CCCH_Message
        msg.from_uper(msg_pl)
        msg_format, rrc_msg, nas_msg = handle_ul_ccch_message(ue, msg)
    elif rrc_msg_type == 6:
        msg = RRCNR.NR_RRC_Definitions.UL_CCCH1_Message
        msg.from_uper(msg_pl)
        msg_format, rrc_msg, nas_msg = handle_ul_ccch1_message(ue, msg)
    elif rrc_msg_type == 7:
        msg = RRCNR.NR_RRC_Definitions.UL_DCCH_Message
        msg.from_uper(msg_pl)
        msg_format, rrc_msg, nas_msg = handle_ul_dcch_message(ue, msg)
    elif rrc_msg_type == -1:
        raise Exception("We timed out waiting for a message :(")
    else:
        raise Exception("Unknown RRC message type")

    return msg_format, rrc_msg, nas_msg


# Uplink Common Control Channel (CCCH)
def handle_ul_ccch_message(ue: NRContext, msg: ASN1Obj):

    # To JSON
    msg_json = msg._to_jval()

    if "rrcSetupRequest" in msg_json["message"]["c1"]:
        l_msg = msg_json["message"]["c1"]["rrcSetupRequest"]["rrcSetupRequest"]
        handle_ul_ccch_rrcSetupRequest(ue, l_msg)
        msg_format = "RRC-SetupRequest"
    elif "rrcResumeRequest" in msg_json["message"]["c1"]:
        l_msg = msg_json["message"]["c1"]["rrcResumeRequest"]["rrcResumeRequest"]
        handle_ul_ccch_rrcResumeRequest(ue, l_msg)
        msg_format = "RRC-ResumeRequest"
    elif "rrcReestablishmentRequest" in msg_json["message"]["c1"]:
        l_msg = msg_json["message"]["c1"]["rrcReestablishmentRequest"][
            "rrcReestablishmentRequest"
        ]
        handle_ul_ccch_rrcReestablishmentRequest(ue, l_msg)
        msg_format = "RRC-ReestablishmentRequest"
    elif "rrcSysInfoRequest" in msg_json["message"]["c1"]:
        l_msg = msg_json["message"]["c1"]["rrcSysInfoRequest"]["rrcSysInfoRequest"]
        handle_ul_ccch_rrcSysInfoRequest(ue, l_msg)
        msg_format = "RRC-SysInfoRequest"
    else:
        raise Exception("Unknown CCCH message")

    return msg_format, msg_json, None


def handle_ul_ccch_rrcSetupRequest(ue: NRContext, msg: ASN1Obj):
    ueIdentity = msg["ue-Identity"]

    if "ng-5G-S-TMSI-Part1" in ueIdentity:
        # 39 bits (rightmost - no shift)
        ue.rrc_context.ue_identity = (
            int(ueIdentity["ng-5G-S-TMSI-Part1"], 16) & 0x7FFFFFFFFF,
            True,
        )
    elif "randomValue" in ueIdentity:
        ue.rrc_context.tmsi = (int(ueIdentity["randomValue"], 16) & 0x7FFFFFFFFF, False)

    # Ignore establishmentCause, not relevant
    # Ignore spare


def handle_ul_ccch_rrcResumeRequest(ue: NRContext, msg: ASN1Obj):
    # Get short I-RNTI # 24 bits
    # Only for resume, not related to C-RNTI
    resumeIdentity = msg["resumeIdentity"]
    ue.rrc_context.static.verify_short_resume_identity(resumeIdentity)

    # Ignore establishmentCause, not relevant
    # Ignore spare


def handle_ul_ccch_rrcReestablishmentRequest(ue: NRContext, msg: ASN1Obj):
    # Get UE identity (ReestabUE-Identity)
    id = msg["ue-Identity"]

    # Check the c-RNTI, physCellId, and shortMAC-I
    if id["c-RNTI"] != ue.rrc_context.c_rnti:
        raise Exception("c-RNTI mismatch")

    # Ignore establishmentCause and physCellId
    # I-MAC requires lower layers (PDCP)


def handle_ul_ccch_rrcSysInfoRequest(ue: NRContext, msg: ASN1Obj):
    # Does not contain any critical information
    # Just ignore the contents
    pass


# Uplink Common Control Channel 1 (CCCH1)
#
# Ever asked yourself why there is a CCCH and a CCCH1?
# Both have a RRCResumeRequest, but the identifier is different:
# - CCCH: The shortI-RNTI-Value is used as resumeIdentity
# - CCCH1: The I-RNTI-Value is used as resumeIdentity (regular size)
# The gNB decides which one to use in SIB1 (useFullResumeID)
def handle_ul_ccch1_message(ue: NRContext, msg: ASN1Obj):
    # To JSON
    msg_json = msg._to_jval()

    if "rrcResumeRequest1" in msg_json["message"]["c1"]:
        l_msg = msg_json["message"]["c1"]["rrcResumeRequest1"]["rrcResumeRequest1"]
        handle_ul_ccch1_rrcResumeRequest1(ue, l_msg)
        msg_format = "RRC-ResumeRequest1"
    else:
        raise Exception("Unknown CCCH1 message")

    # Again ignore establishmentCause and spare
    return msg_format, msg_json, None


# Selection of this messages while resuming the rrc connection depends on SIB1 content.
# In SIB1 there is an IE - useFullResumeID
# If this IE is present then UE shall use useFullResumeID (I-RNTI-Value) as
# resumeIdentity  - which means it shall trigger RRCResumeRequest1.
def handle_ul_ccch1_rrcResumeRequest1(ue: NRContext, msg: ASN1Obj):
    # Get I-RNTI # 38 bits (long)
    resumeIdentity = msg["resumeIdentity"]
    ue.rrc_context.static.verify_resume_identity(resumeIdentity)

    # Get the 16 bit short MAC-I
    mac = msg["mac-I"]
    if not ue.rrc_context.verify_mac(mac):
        raise Exception("MAC verification failed")


# Uplink Dedicated Control Channel
def handle_ul_dcch_message(ue: NRContext, msg: ASN1Obj):
    # To JSON
    msg_json = msg._to_jval()
    nas_structure = None

    # All Options
    c1 = msg_json["message"]["c1"]

    if "measurementReport" in c1:
        # Ignore the measurement report
        msg_type = None
        pass

    elif "rrcReconfigurationComplete" in c1:
        l_msg = c1["rrcReconfigurationComplete"]
        handle_ul_dcch_rrcReconfigurationComplete(ue, l_msg)
        msg_type = "RRC-ReconfigurationComplete"

    elif "rrcSetupComplete" in c1:
        l_msg = c1["rrcSetupComplete"]
        msg_sub_type, nas_structure = handle_ul_dcch_rrcSetupComplete(ue, l_msg)
        msg_type = "RRC-SetupComplete-" + msg_sub_type  # There is always a NAS payload

    elif "rrcReestablishmentComplete" in c1:
        l_msg = c1["rrcReestablishmentComplete"]
        handle_ul_dcch_rrcReestablishmentComplete(ue, l_msg)
        msg_type = "RRC-ReestablishmentComplete"

    elif "rrcResumeComplete" in c1:
        l_msg = c1["rrcResumeComplete"]
        msg_sub_type = handle_ul_dcch_rrcResumeComplete(ue, l_msg)
        msg_type = (
            "RRC-ResumeComplete"
            if msg_sub_type is None
            else "RRC-ResumeComplete-" + msg_sub_type
        )

    elif "securityModeComplete" in c1:
        l_msg = c1["securityModeComplete"]
        handle_ul_dcch_securityModeComplete(ue, l_msg)
        msg_type = "RRC-SecurityModeComplete"

    elif "securityModeFailure" in c1:
        l_msg = c1["securityModeFailure"]
        handle_ul_dcch_securityModeFailure(ue, l_msg)
        msg_type = "RRC-SecurityModeFailure"

    elif "ulInformationTransfer" in c1:
        l_msg = c1["ulInformationTransfer"]
        msg_sub_type, nas_structure = handle_ul_dcch_ulInformationTransfer(ue, l_msg)
        msg_type = "RRC-ULInformationTransfer-" + msg_sub_type

    elif "locationMeasurementIndication" in c1:
        # LocationMeasurementIndication ignored
        msg_type = None
    elif "ueCapabilityInformation" in c1:
        l_msg = c1["ueCapabilityInformation"]
        handle_ul_dcch_ueCapabilityInformation(ue, l_msg)
        msg_type = "RRC-UECapabilityInformation"
    elif "counterCheckResponse" in c1:
        l_msg = c1["counterCheckResponse"]
        handle_ul_dcch_counterCheckResponse(ue, l_msg)
        msg_type = "RRC-CounterCheckResponse"
    elif "ueAssistanceInformation" in c1:
        # Ignore the UE assistance information
        msg_type = None
    elif "failureInformation" in c1:
        msg_type = "RRC-FailureInformation"
        # Dump the contents
        logger.warning(f"Debug (failureInfo): {msg_json}")
    else:
        msg_type = "RRC-Other"
        # raise Exception("Unknown DCCH message")

    # The messageClassExtension is optional
    if "messageClassExtension" in msg_json["message"]:
        c2 = msg_json["message"]["messageClassExtension"]["c2"]

        if "ueInformationResponse-r16" in c2:
            l_msg = c2["ueInformationResponse-r16"]
            handle_ul_dcch_ueInformationResponse(ue, l_msg)
            msg_type = "RRC-UEInformationResponse"
        else:
            msg_type = "RRC-Other"

    return msg_type, msg_json, nas_structure


# The RRCConnectionReconfigurationComplete message is used to
# confirm the successful completion of an RRC connection reconfiguration.
def handle_ul_dcch_rrcReconfigurationComplete(ue: NRContext, msg: ASN1Obj):
    # Get txID
    txID = msg["rrc-TransactionIdentifier"]
    if not ue.rrc_context.verify_transaction_id(txID):
        raise Exception("Transaction ID verfication failed")

    # Does not seem to contain state information, which is critical for security or state
    # transitions. So, we can ignore the contents. (There is only some diagnostic information)
    # cf. rlf-InfoAvailable-r10 (Radio Link Failure Information Available)
    # cf. logMeasAvailable-r10 (Logged Measurement Information Available)


# The RRCConnectionReestablishmentComplete message is used to confirm the successful
# completion of an RRC connection re-establishment.
def handle_ul_dcch_rrcReestablishmentComplete(ue: NRContext, msg: ASN1Obj):
    # Get txID
    txID = msg["rrc-TransactionIdentifier"]
    if not ue.rrc_context.verify_transaction_id(txID):
        raise Exception("Transaction ID verfication failed")

    # C.f. above, no critical information is present in the message. So, we can
    # ignore the contents. The important information is the message type, which
    # indicates the state transition.


# The RRCConnectionSetupComplete message is used to confirm the successful completion
# of an RRC connection establishment.
def handle_ul_dcch_rrcSetupComplete(ue: NRContext, msg: json):
    # Get txID
    txID = msg["rrc-TransactionIdentifier"]

    # Only works in online mode
    if not ue.rrc_context.verify_transaction_id(txID):
        raise Exception("Transaction ID verification failed")

    logger.debug(f"txID: {txID}")

    # Get the IEs
    payl = msg["criticalExtensions"]["rrcSetupComplete"]

    # Get selectedPLMN-Identity
    selectedPLMN_Identity = payl["selectedPLMN-Identity"]
    logger.debug(f"selectedPLMN-Identity: {selectedPLMN_Identity}")
    ue.rrc_context.set_selected_plmn_identity(selectedPLMN_Identity)

    # Get registeredMME - Optional but important
    if "registeredMME" in payl:
        registeredMME = payl["registeredMME"]

        if "plmn-Identity" in registeredMME:
            plmn_Identity = registeredMME["plmn-Identity"]

            logger.debug(f"plmn-Identity: {plmn_Identity}")
            mnc = plmn_Identity["mnc"]
            mcc = plmn_Identity["mcc"]

            ue.rrc_context.static.verify_mcc(mcc)
            ue.rrc_context.static.verify_mnc(mnc)

    # Possibly get the S-TMSI part2 or the total S-TMSI
    if "ng-5G-S-TMSI-Value" in payl:
        if "ng-5G-S-TMSI-Part2" in payl["ng-5G-S-TMSI-Value"]:
            # Add the part2 to the existing TMSI
            # The rightmost 8 bits, skipping the first 39 bits
            ue.rrc_context.tmsi |= (
                payl["ng-5G-S-TMSI-Value"]["ng-5G-S-TMSI-Part2"] & 0xFF
            ) << 39
        else:
            # Use the full TMSI
            ue.rrc_context.tmsi = payl["ng-5G-S-TMSI-Value"]

    # It is a required IE, so we can access it directly
    # Get dedicatedInfoNAS - Dispatch to NAS handler
    # Convert hex to bytes
    if len(payl["dedicatedNAS-Message"]) > 0:
        sub_type, nas_structure = nas_sdu(ue, bytes.fromhex(payl["dedicatedNAS-Message"]))
    else:
        sub_type, nas_structure = "EMPTY", None
    return sub_type, nas_structure

    # Ignore nonCriticalExtension for now


# The RRCResumeComplete message is used to confirm the successful
# completion of an RRC connection resumption.
def handle_ul_dcch_rrcResumeComplete(ue: NRContext, msg: ASN1Obj):
    txId = msg["rrc-TransactionIdentifier"]

    if not ue.rrc_context.verify_transaction_id(txId):
        raise Exception("Transaction ID verification failed")

    rrcResume = msg["criticalExtensions"]["rrcResumeComplete"]

    # Get the selectedPLMN-Identity
    if "selectedPLMN-Identity" in rrcResume:
        selectedPLMN_Identity = rrcResume["selectedPLMN-Identity"]
        # TODO: Store the selected PLMN identity, or check
        logger.debug(f"selectedPLMN-Identity: {selectedPLMN_Identity}")

    msg_type = None
    # Get dedicatedNAS-Message
    if "dedicatedNAS-Message" in rrcResume:
        nas_pl = rrcResume["dedicatedNAS-Message"]
        if len(nas_pl) > 0:
            msg_type, nas_structure = nas_sdu(ue, nas_pl)
        else:
            msg_type, nas_structure = "EMPTY", None

    return msg_type, nas_structure
    # Non-critical extensions only have measurementReport, ignore


# The SecurityModeComplete message is used to confirm the successful
# completion of a security mode command.
def handle_ul_dcch_securityModeComplete(ue: NRContext, msg: ASN1Obj):
    # Get txID
    txID = msg["rrc-TransactionIdentifier"]
    if not ue.rrc_context.verify_transaction_id(txID):
        raise Exception("Transaction ID verification failed")
    logger.debug(f"txID: {txID}")

    # SM Complete received
    ue.rrc_context.smcmp_recv = True

    # The securityModeComplete is only informative no
    # extra information is present, not even NAS


# The SecurityModeFailure message is used to indicate an unsuccessful
# completion of a security mode command.
def handle_ul_dcch_securityModeFailure(ue: NRContext, msg: ASN1Obj):
    # Get txID
    txID = msg["rrc-TransactionIdentifier"]
    logger.debug(f"txID: {txID}")

    if not ue.rrc_context.verify_transaction_id(txID):
        raise Exception("Transaction ID verification failed")


    # Again only informative, no extra information is present
    # (no NAS payload)


# The UECapabilityInformation message is used to transfer of UE radio access
# capabilities requested by the EUTRAN.
def handle_ul_dcch_ueCapabilityInformation(ue: NRContext, msg: ASN1Obj):
    # Get txID
    txID = msg["rrc-TransactionIdentifier"]
    logger.debug(f"txID: {txID}")
    if not ue.rrc_context.verify_transaction_id(txID):
        raise Exception("Transaction ID verification failed")

    # The ueCapabilityInformation-r8 is critical

    #capabs = msg["criticalExtensions"]["ueCapabilityInformation"][
    #    "ue-CapabilityRAT-ContainerList"
    #]

    # Parse the container list
    # -- ASN1START
    # UE-CapabilityRAT-ContainerList ::=    SEQUENCE (SIZE (0..maxRAT-CapabilityContainers)) OF UE-CapabilityRAT-Container
    # UE-CapabilityRAT-Container ::=        SEQUENCE {
    #     rat-Type                              RAT-Type,
    #     ue-CapabilityRAT-Container
    #             OCTET STRING
    # }
    # -- ASN1STOP

    #for cnt in capabs:
    #    rat_type = cnt["rat-Type"]
    #    ue_capab = cnt["ue-CapabilityRAT-Container"]

    #    logger.debug(f"rat-Type: {rat_type}")
    #    logger.debug(f"ue-CapabilityRAT-Container: {ue_capab}")

        # TODO: Store the UE capabilities - they should be replayed as part of the protocol
        # Parsing the container is more complex, as it is treated as an octet string
        # But it should not be required for the state machine

    # No NAS can be present


# The UEInformationResponse message is used by the UE to transfer
# the information requested by the E-UTRAN.
def handle_ul_dcch_ueInformationResponse(ue: NRContext, msg: ASN1Obj):
    txID = msg["rrc-TransactionIdentifier"]
    logger.debug(f"txID: {txID}")

    if not ue.rrc_context.verify_transaction_id(txID):
        raise Exception("Transaction ID verification failed")

    # The ueInformationResponse-r8 is critical
    # Just dump it to the console for now, since the information is not used
    ue_info = msg["criticalExtensions"]["c1"]["ueInformationResponse-r8"]
    logger.debug(f"ueInformationResponse-r8: {ue_info}")

    # No NAS can be present


def handle_ul_dcch_counterCheckResponse(ue: NRContext, msg: ASN1Obj):
    # Get txID
    txID = msg["rrc-TransactionIdentifier"]
    logger.debug(f"txID: {txID}")
    if not ue.rrc_context.verify_transaction_id(txID):
        raise Exception("Transaction ID verification failed")

    counter_check = msg["criticalExtensions"]["counterCheckResponse"]
    # Cannot verify but, we printi it
    logger.info(f"Got counter check response: {counter_check}")

    # No NAS can be present


# The ULInformationTransfer message is used for the uplink transfer of NAS,non-3GPP
# dedicated information, or IAB-DU specific F1-C related information.
def handle_ul_dcch_ulInformationTransfer(ue: NRContext, msg: ASN1Obj):
    # No txID present
    # We use the NR definition

    nas_pl = None
    ul_info = msg["criticalExtensions"]["ulInformationTransfer"]

    if "dedicatedNAS-Message" in ul_info:
        nas_pl = ul_info["dedicatedNAS-Message"]
    else:
        raise Exception("No NAS payload in ULInformationTransfer", msg)

    nas_pl = bytes.fromhex(ul_info["dedicatedNAS-Message"])

    # Dispatch to NAS handler
    if len(nas_pl) > 0:
        msg_type = nas_sdu(ue, nas_pl)
    else:
        msg_type = "EMPTY"

    return msg_type
