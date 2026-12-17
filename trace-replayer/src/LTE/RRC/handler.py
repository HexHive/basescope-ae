import json

from context.lteue import *
from LTE.RRC.generator import LTERRCChannel
from LTE.NAS.decoder import nas_sdu

from pycrate_asn1rt.utils import *
from pycrate_asn1rt.asnobj import ASN1Obj
from pycrate_asn1dir import RRCLTE

#
# Top-Level Handler for RRC messages
#
def handle_ul_rrc(ue: LTEContext, msg_pl: bytes, rrc_msg_type: int):
    if rrc_msg_type == LTERRCChannel.UL_CCCH:
        msg = RRCLTE.EUTRA_RRC_Definitions.UL_CCCH_Message
        msg.from_uper(msg_pl)
        msg_format = handle_ul_ccch_message(ue, msg)
    elif rrc_msg_type == LTERRCChannel.UL_DCCH:
        msg = RRCLTE.EUTRA_RRC_Definitions.UL_DCCH_Message
        msg.from_uper(msg_pl)
        msg_format = handle_ul_dcch_message(ue, msg)
    elif rrc_msg_type == -1:
        raise Exception("Timeout while waiting for message")
    else:
        raise Exception(f"Unrecognized RRC message type: {rrc_msg_type}")

    return "LTERRC-" + msg_format

# UL-CCCH-Message ::= SEQUENCE {
#     message                    UL-CCCH-MessageType
# }
# UL-CCCH-MessageType ::= CHOICE {
#     c1                        CHOICE {
#         rrcConnectionReestablishmentRequest        RRCConnectionReestablishmentRequest,
#         rrcConnectionRequest                    RRCConnectionRequest
#     },
#     messageClassExtension    CHOICE {
#         c2                        CHOICE {
#             rrcConnectionResumeRequest-r13        RRCConnectionResumeRequest-r13
#         },
#         messageClassExtensionFuture-r13    CHOICE {
#             c3                        CHOICE {
#                 rrcEarlyDataRequest-r15            RRCEarlyDataRequest-r15,
#                 spare3    NULL,spare2    NULL,spare1    NULL
#             },
#             messageClassExtensionFuture-r15        SEQUENCE {}
#         }
#     }
# }


def handle_ul_ccch_message(ue: LTEContext, msg: ASN1Obj):
    msg_json = msg._to_jval()
    msg_res = "INVAL"

    if "rrcConnectionReestablishmentRequest" in msg_json["message"]["c1"]:
        l_msg = msg_json["message"]["c1"]["rrcConnectionReestablishmentRequest"]
        sub_type = handle_ul_ccch_rrcConnectionReestablishmentRequest(ue, l_msg)
        msg_res = "ConnectionReestablishmentRequest"

    elif "rrcConnectionRequest" in msg_json["message"]["c1"]:
        l_msg = msg_json["message"]["c1"]["rrcConnectionRequest"]
        sub_type = handle_ul_ccch_rrcConnectionRequest(ue, l_msg)
        msg_res = "ConnectionRequest"

    elif (
        "rrcConnectionResumeRequest-r13"
        in msg_json["message"]["messageClassExtension"]["c2"]
    ):
        l_msg = msg_json["message"]["messageClassExtension"]["c2"][
            "rrcConnectionResumeRequest-r13"
        ]
        sub_type = handle_ul_ccch_rrcConnectionResumeRequest_r13(ue, l_msg)
        msg_res = "ConnectionResumeRequest-r13"

    elif (
        "rrcEarlyDataRequest-r15"
        in msg_json["message"]["messageClassExtension"][
            "messageClassExtensionFuture-r13"
        ]["c3"]
    ):
        l_msg = msg_json["message"]["messageClassExtension"][
            "messageClassExtensionFuture-r13"
        ]["c3"]["rrcEarlyDataRequest-r15"]
        sub_type = handle_ul_ccch_rrcEarlyDataRequest_r15(ue, l_msg)
        msg_res = "EarlyDataRequest-r15"

    else:
        raise Exception(f"Unknown CCCH message:\n{msg_json}")

    return msg_res + ('-'+sub_type if sub_type is not None else '')


def handle_ul_ccch_rrcConnectionReestablishmentRequest(ue: LTEContext, l_msg):
    core = l_msg["criticalExtensions"]["rrcConnectionReestablishmentRequest-r8"]

    # Discard MAC and Physical Cell ID for checks
    ue_c_rnti = core["ue-Identity"]["c-RNTI"]

    if ue_c_rnti != ue.rrc_context.c_rnti:
        raise Exception("c-RNTI mismatch")


def handle_ul_ccch_rrcConnectionRequest(ue: LTEContext, l_msg):
    # Using R8 (LTE) features, not compatible with 5GC

    ue_identity = l_msg["criticalExtensions"]["rrcConnectionRequest-r8"]["ue-Identity"]

    if "s-TMSI" in ue_identity:
        ue.rrc_context.ue_identity = [
            (int(ue_identity["m-TMSI"], base=16) & 0xFFFFFFFF)
            | (ue_identity["mmec"] << 32),
            True,
        ]

    elif "randomValue" in ue_identity:
        ue.rrc_context.ue_identity = [int(ue_identity["randomValue"], base=16), False]


def handle_ul_ccch_rrcConnectionResumeRequest_r13(ue: LTEContext, l_msg):
    resume_id = l_msg["criticalExtensions"]

    if "rrcConnectionResumeRequest-r13" in resume_id:
        # Get the ID and try to do something out of it
        id_choice = resume_id["rrcConnectionResumeRequest-r13"]["resumeIdentity-r13"]

        # Full ID, so we can it directly
        if "resumeID-r13" in id_choice:
            full_id = id_choice["resumeID-r13"]

            if full_id != ue.rrc_context.ue_identity[0]:
                raise Exception("UE Identity changed - mismatch detected")

        # truncated ID
        else:
            trunc_id = id_choice["truncatedResumeID-r13"]
            own_trunc = ue.rrc_context.ue_identity[0] & 0xFFFFFF

            if trunc_id != own_trunc:
                raise Exception("UE Identity changed - mismatch detected")


def handle_ul_ccch_rrcEarlyDataRequest_r15(ue: LTEContext, l_msg):
    core = l_msg["criticalExtensions"]

    # Skip R16 (5GC) related parts
    if "rrcEarlyDataRequest-r15" in core:
        payl = core["rrcEarlyDataRequest-r15"]

        # Get the TMSI and save it
        ue.rrc_context.ue_identity = (int(payl["s-TMSI-r15"]["m-TMSI"], base=2)) | (
            core["rrcEarlyDataRequest-r15"]["s-TMSI-r15"]["mmec"] << 32
        )

        # Pass the NAS info up to it
        # Is required
        if len(payl(["dedicatedInfoNAS-r15"])) > 0:
            sub_type = nas_sdu(ue, bytes.fromhex(payl["dedicatedNAS-Message"]))
        else:
            sub_type = "EMPTY"

        return sub_type

    else:
        return "UNSUPPORTED"

#     c1                        CHOICE {
#     csfbParametersRequestCDMA2000                CSFBParametersRequestCDMA2000,
#     measurementReport                            MeasurementReport,
#     rrcConnectionReconfigurationComplete        RRCConnectionReconfigurationComplete,
#     rrcConnectionReestablishmentComplete        RRCConnectionReestablishmentComplete,
#     rrcConnectionSetupComplete                    RRCConnectionSetupComplete,
#     securityModeComplete                        SecurityModeComplete,
#     securityModeFailure                            SecurityModeFailure,
#     ueCapabilityInformation                        UECapabilityInformation,
#     ulHandoverPreparationTransfer                ULHandoverPreparationTransfer,
#     ulInformationTransfer                        ULInformationTransfer,
#     counterCheckResponse                        CounterCheckResponse,
#     ueInformationResponse-r9                    UEInformationResponse-r9,
#     proximityIndication-r9                        ProximityIndication-r9,
#     rnReconfigurationComplete-r10                RNReconfigurationComplete-r10,
#     mbmsCountingResponse-r10                    MBMSCountingResponse-r10,
#     interFreqRSTDMeasurementIndication-r10        InterFreqRSTDMeasurementIndication-r10
# },
# messageClassExtension    CHOICE {
#     c2                            CHOICE {
#         ueAssistanceInformation-r11            UEAssistanceInformation-r11,
#         inDeviceCoexIndication-r11            InDeviceCoexIndication-r11,
#         mbmsInterestIndication-r11            MBMSInterestIndication-r11,
#         scgFailureInformation-r12            SCGFailureInformation-r12,
#         sidelinkUEInformation-r12            SidelinkUEInformation-r12,
#         wlanConnectionStatusReport-r13        WLANConnectionStatusReport-r13,
#         rrcConnectionResumeComplete-r13        RRCConnectionResumeComplete-r13,
#         ulInformationTransferMRDC-r15        ULInformationTransferMRDC-r15,
#         scgFailureInformationNR-r15            SCGFailureInformationNR-r15,
#         measReportAppLayer-r15                MeasReportAppLayer-r15,
#         failureInformation-r15                FailureInformation-r15,
#         ulDedicatedMessageSegment-r16        ULDedicatedMessageSegment-r16,
#         purConfigurationRequest-r16            PURConfigurationRequest-r16,
#         failureInformation-r16                FailureInformation-r16,
#         mcgFailureInformation-r16            MCGFailureInformation-r16,
#         ulInformationTransferIRAT-r16        ULInformationTransferIRAT-r16
#     },


def handle_ul_dcch_message(ue: LTEContext, msg: ASN1Obj):
    msg_json = msg._to_jval()

    msg_res = "INVAL"

    # Handle c1 message choices
    if "c1" in msg_json["message"]:
        c1_msg = msg_json["message"]["c1"]

        if "rrcConnectionReconfigurationComplete" in c1_msg:
            sub_type = handle_ul_dcch_rrcConnectionReconfigurationComplete(
                ue, c1_msg["rrcConnectionReconfigurationComplete"]
            )
            msg_res = "ConncectionReconfigurationComplete"
        elif "rrcConnectionReestablishmentComplete" in c1_msg:
            sub_type = handle_ul_dcch_rrcConnectionReestablishmentComplete(
                ue, c1_msg["rrcConnectionReestablishmentComplete"]
            )
            msg_res = "ConnectionReestablishmentComplete"
        elif "rrcConnectionSetupComplete" in c1_msg:
            sub_type = handle_ul_dcch_rrcConnectionSetupComplete(
                ue, c1_msg["rrcConnectionSetupComplete"]
            )
            msg_res = "ConnectionSetupComplete"
        elif "securityModeComplete" in c1_msg:
            sub_type = handle_ul_dcch_securityModeComplete(ue, c1_msg["securityModeComplete"])
            msg_res = "securityModeComplete"
        elif "securityModeFailure" in c1_msg:
            sub_type = handle_ul_dcch_securityModeFailure(ue, c1_msg["securityModeFailure"])
            msg_res = "securityModeFailure"
        elif "ueCapabilityInformation" in c1_msg:
            sub_type = handle_ul_dcch_ueCapabilityInformation(
                ue, c1_msg["ueCapabilityInformation"]
            )
            msg_res = "ueCapabilityInformation"
        elif "ulInformationTransfer" in c1_msg:
            sub_type = handle_ul_dcch_ulInformationTransfer(ue, c1_msg["ulInformationTransfer"])
            msg_res = "ulInformationTransfer"
        elif "measurementReport" in c1_msg:
            sub_type = handle_ul_dcch_measurementReport(ue, c1_msg["measurementReport"])
            msg_res = "measurementReport"
        elif "csfbParametersRequestCDMA2000" in c1_msg:
            sub_type = handle_ul_dcch_csfbParametersRequestCDMA2000(
                ue, c1_msg["csfbParametersRequestCDMA2000"]
            )
            msg_res = "csfbParametersRequestCDMA2000"
        elif "ulHandoverPreparationTransfer" in c1_msg:
            sub_type = handle_ul_dcch_ulHandoverPreparationTransfer(
                ue, c1_msg["ulHandoverPreparationTransfer"]
            )
            msg_res = "ulHandoverPreparationTransfer"
        elif "counterCheckResponse" in c1_msg:
            sub_type = handle_ul_dcch_counterCheckResponse(ue, c1_msg["counterCheckResponse"])
            msg_res = "counterCheckResponse"
        elif "ueInformationResponse-r9" in c1_msg:
            sub_type = handle_ul_dcch_ueInformationResponse_r9(
                ue, c1_msg["ueInformationResponse-r9"]
            )
            msg_res = "ueInformationResponse-r9"
        elif "proximityIndication-r9" in c1_msg:
            sub_type = handle_ul_dcch_proximityIndication_r9(ue, c1_msg["proximityIndication-r9"])
            msg_res = "proximityIndication-r9"
        elif "rnReconfigurationComplete-r10" in c1_msg:
            sub_type = handle_ul_dcch_rnReconfigurationComplete_r10(
                ue, c1_msg["rnReconfigurationComplete-r10"]
            )
            msg_res = "rnReconfigurationComplete-r10"
        elif "mbmsCountingResponse-r10" in c1_msg:
            sub_type = handle_ul_dcch_mbmsCountingResponse_r10(
                ue, c1_msg["mbmsCountingResponse-r10"]
            )
            msg_res = "mbmsCountingResponse-r10"
        elif "interFreqRSTDMeasurementIndication-r10" in c1_msg:
            sub_type = handle_ul_dcch_interFreqRSTDMeasurementIndication_r10(
                ue, c1_msg["interFreqRSTDMeasurementIndication-r10"]
            )
            msg_res = "interFreqRSTDMeasurementIndication-r10"

    # Handle messageClassExtension.c2 message choices
    elif (
        "messageClassExtension" in msg_json["message"]
        and "c2" in msg_json["message"]["messageClassExtension"]
    ):
        c2_msg = msg_json["message"]["messageClassExtension"]["c2"]

        if "ueAssistanceInformation-r11" in c2_msg:
            sub_type = handle_ul_dcch_ueAssistanceInformation_r11(
                ue, c2_msg["ueAssistanceInformation-r11"]
            )
            msg_res = "ueAssistanceInformation-r11"
        elif "inDeviceCoexIndication-r11" in c2_msg:
            sub_type = handle_ul_dcch_inDeviceCoexIndication_r11(
                ue, c2_msg["inDeviceCoexIndication-r11"]
            )
            msg_res = "inDeviceCoexIndication-r11"
        elif "mbmsInterestIndication-r11" in c2_msg:
            sub_type = handle_ul_dcch_mbmsInterestIndication_r11(
                ue, c2_msg["mbmsInterestIndication-r11"]
            )
            msg_res = "mbmsInterestIndication-r11"
        elif "scgFailureInformation-r12" in c2_msg:
            sub_type = handle_ul_dcch_scgFailureInformation_r12(
                ue, c2_msg["scgFailureInformation-r12"]
            )
            msg_res = "scgFailureInformation-r12"
        elif "sidelinkUEInformation-r12" in c2_msg:
            sub_type = handle_ul_dcch_sidelinkUEInformation_r12(
                ue, c2_msg["sidelinkUEInformation-r12"]
            )
            msg_res = "sidelinkUEInformation-r12"
        elif "wlanConnectionStatusReport-r13" in c2_msg:
            sub_type = handle_ul_dcch_wlanConnectionStatusReport_r13(
                ue, c2_msg["wlanConnectionStatusReport-r13"]
            )
            msg_res = "wlanConnectionStatusReport-r13"
        elif "rrcConnectionResumeComplete-r13" in c2_msg:
            sub_type = handle_ul_dcch_rrcConnectionResumeComplete_r13(
                ue, c2_msg["rrcConnectionResumeComplete-r13"]
            )
            msg_res = "ConnectionResumeComplete-r13"
        elif "ulInformationTransferMRDC-r15" in c2_msg:
            sub_type = handle_ul_dcch_ulInformationTransferMRDC_r15(
                ue, c2_msg["ulInformationTransferMRDC-r15"]
            )
            msg_res = "ulInformationTransferMRDC-r15"
        elif "scgFailureInformationNR-r15" in c2_msg:
            sub_type = handle_ul_dcch_scgFailureInformationNR_r15(
                ue, c2_msg["scgFailureInformationNR-r15"]
            )
            msg_res = "scgFailureInformationNR-r15"
        elif "measReportAppLayer-r15" in c2_msg:
            sub_type = handle_ul_dcch_measReportAppLayer_r15(ue, c2_msg["measReportAppLayer-r15"])
            msg_res = "measReportAppLayer-r15"
        elif "failureInformation-r15" in c2_msg:
            sub_type = handle_ul_dcch_failureInformation_r15(ue, c2_msg["failureInformation-r15"])
            msg_res = "failureInformation-r15"
        elif "ulDedicatedMessageSegment-r16" in c2_msg:
            sub_type = handle_ul_dcch_ulDedicatedMessageSegment_r16(
                ue, c2_msg["ulDedicatedMessageSegment-r16"]
            )
            msg_res = "ulDedicatedMessageSegment-r16"
        elif "purConfigurationRequest-r16" in c2_msg:
            sub_type = handle_ul_dcch_purConfigurationRequest_r16(
                ue, c2_msg["purConfigurationRequest-r16"]
            )
            msg_res = "purConfigurationRequest-r16"
        elif "failureInformation-r16" in c2_msg:
            sub_type = handle_ul_dcch_failureInformation_r16(ue, c2_msg["failureInformation-r16"])
            msg_res = "failureInformation-r16"
        elif "mcgFailureInformation-r16" in c2_msg:
            sub_type = handle_ul_dcch_mcgFailureInformation_r16(
                ue, c2_msg["mcgFailureInformation-r16"]
            )
            msg_res = "mcgFailureInformation-r16"
        elif "ulInformationTransferIRAT-r16" in c2_msg:
            sub_type = handle_ul_dcch_ulInformationTransferIRAT_r16(
                ue, c2_msg["ulInformationTransferIRAT-r16"]
            )
            msg_res = f"ulInformationTransferIRAT-r16"
    else:
        raise Exception(f"Unknown DCCH message:\n{msg_json}")

    return msg_res + ('-'+sub_type if sub_type is not None else '')

# Handler function stubs for individual messages
def handle_ul_dcch_rrcConnectionReconfigurationComplete(ue: LTEContext, msg):
    pass


def handle_ul_dcch_rrcConnectionReestablishmentComplete(ue: LTEContext, msg):
    # Only relevant state: TXID
    # Rest is PHY layer information for logging
    txID = msg["rrc-TransactionIdentifier"]

    if not ue.rrc_context.verify_transaction_id(txID):
        raise Exception("TXID Verification Failed")


def handle_ul_dcch_rrcConnectionSetupComplete(ue: LTEContext, msg):
    txID = msg["rrc-TransactionIdentifier"]
    if not ue.rrc_context.verify_transaction_id(txID):
        raise Exception("TXID Verification Failed")

    core = msg["criticalExtensions"]["c1"]["rrcConnectionSetupComplete-r8"]

    # Check registered MME, if available
    if "registeredMME" in core:
        reg_mme = core["registeredMME"]
        if "plmn-Identity" in reg_mme:
            # Check MNC
            if reg_mme["plmn-Identity"]["mnc"] != ue.rrc_context.mnc:
                raise Exception("MNC mismatch in rrcConnectionSetupComplete")

            # Chekc MCC if exists
            if "mcc" in reg_mme["plmn-Idenitty"]:
                mcc = reg_mme["plmn-Identity"]["mcc"]
                if mcc != ue.rrc_context.mcc:
                    raise Exception(
                        f"MCC mismatch in rrcConnectionSetupComplete: Got {mcc}; Expected: {ue.rrc_context.mcc}"
                    )

    # Process NAS if length is positive
    if len(core["dedicatedInfoNAS"]) > 0:
        sub_type = nas_sdu(ue, bytes.fromhex(core["dedicatedInfoNAS"]))
    else:
        sub_type = "EMPTY"

    return sub_type


def handle_ul_dcch_securityModeComplete(ue: LTEContext, msg):
    txID = msg["rrc-TransactionIdentifier"]
    if not ue.rrc_context.verify_transaction_id(txID):
        raise Exception("TXID Verification Failed")

    # No other relevant information for us here


def handle_ul_dcch_securityModeFailure(ue: LTEContext, msg):
    txID = msg["rrc-TransactionIdentifier"]
    if not ue.rrc_context.verify_transaction_id(txID):
        raise Exception("TXID Verification Failed")

    # No other relevant information for us here


def handle_ul_dcch_ueCapabilityInformation(ue: LTEContext, msg):
    txID = msg["rrc-TransactionIdentifier"]
    if not ue.rrc_context.verify_transaction_id(txID):
        raise Exception("TXID Verification Failed")

    # Rest is paging info and UE RAT Capabilities
    # It is not useful to us, since there is no security
    # relevant information tied to it.


def handle_ul_dcch_ulInformationTransfer(ue: LTEContext, msg):
    core = msg["criticalExtensions"]["c1"]

    if "ulInformationTransfer-r8" in core:
        # Now, get the dedicated NAS (CDMA2000 not supported)
        r8_Transfer = core["ulInformationTransfer-r8"]["dedicatedInfoType"]
        if "dedicatedInfoNAS" in r8_Transfer:
            sub_type = nas_sdu(ue, bytes.fromhex(r8_Transfer["dedicatedInfoNAS"]))
        else:
            subtype = "CDMA2000_PAYL"
    elif "ulInformationTransfer-r16" in core:
        r16_Transfer = core["ulInformationTransfer-r16"]["dedicatedInfoType"]
        if "dedicatedInfoNAS" in r16_Transfer:
            sub_type = nas_sdu(ue, bytes.fromhex(r16_Transfer["dedicatedInfoNAS"]))
        else:
            sub_type = "CDMA2000_PAYL"

    return sub_type


def handle_ul_dcch_measurementReport(ue: LTEContext, msg):
    # No relevant information for us (measurement of PHY layer info)
    pass


def handle_ul_dcch_csfbParametersRequestCDMA2000(ue: LTEContext, msg):
    # No relevant info here
    pass


def handle_ul_dcch_ulHandoverPreparationTransfer(ue: LTEContext, msg):
    # I'd be surprised to see this being called from an emulated baseband
    # so let's fail when we encounter one
    raise Exception("Unhandled CDMA2000 message")


def handle_ul_dcch_counterCheckResponse(ue: LTEContext, msg):
    # Due to the modeling we perform, hiding the PDCP layer, checking
    # the counters does not make sense: The first layer we can model
    # is exclusively the RRC layer, not the PDCP one below.
    pass


def handle_ul_dcch_ueInformationResponse_r9(ue: LTEContext, msg):
    txID = msg["rrc-TransactionIdentifier"]
    if not ue.rrc_context.verify_transaction_id(txID):
        raise Exception("TXID Verification Failed")

    # Information passed: Random Access and Radio Link information (MAC/RLC)
    # RLF and RACH reports are PHY layer only. For us not relevant


def handle_ul_dcch_proximityIndication_r9(ue: LTEContext, msg):
    # Physical layer info
    pass


def handle_ul_dcch_rnReconfigurationComplete_r10(ue: LTEContext, msg):
    txID = msg["rrc-TransactionIdentifier"]
    if not ue.rrc_context.verify_transaction_id(txID):
        raise Exception("TXID Verification Failed")

    # Successful RN reconfiguration is confirmed. Nothing else


def handle_ul_dcch_mbmsCountingResponse_r10(ue: LTEContext, msg):
    # Multimedia Broadcast Multicast Service
    # Only for delivering broadcast / multicast, not relevatn to security context
    pass


def handle_ul_dcch_interFreqRSTDMeasurementIndication_r10(ue: LTEContext, msg):
    # Measurement related (gaps in measuremnt - not interesting to us though)
    pass


# Extension message handlers
def handle_ul_dcch_ueAssistanceInformation_r11(ue: LTEContext, msg):
    # Information on preferred bandwidths and power consumption
    # NOTE: power consumption might be of interest to us, but since it is only
    # information and not a request, the eNB can also skip it.
    pass


def handle_ul_dcch_inDeviceCoexIndication_r11(ue: LTEContext, msg):
    # In device co-existance is when using multiple radio access technologies
    # simultaneously - e.g. Wi-Fi and Bluetooth, or GPS, 5G, ...

    # 5G does not have this message type since it operates on a wider frequency
    # range and can omit self-interference at the receiver.

    # Again this is a PHY, i.e. radio related message, that we do not dissect
    pass


def handle_ul_dcch_mbmsInterestIndication_r11(ue: LTEContext, msg):
    # We do not process MBMS indications, they are not relevant to the security state
    pass


def handle_ul_dcch_scgFailureInformation_r12(ue: LTEContext, msg):
    # Secondary Cell Group failure
    # for a UE that is connected to mulitple base stations at the same time
    # This message is used to tell the primary cell group (i.e. the main eNB)
    # that there was a failure, e.g. RLF.

    # But it is not containing information relevant to security state, so skip
    pass


def handle_ul_dcch_sidelinkUEInformation_r12(ue: LTEContext, msg):
    # UE to UE communication - skip
    pass


def handle_ul_dcch_wlanConnectionStatusReport_r13(ue: LTEContext, msg):
    # Skip for out of band communication indication, not relevant for ctx.
    pass


def handle_ul_dcch_rrcConnectionResumeComplete_r13(ue: LTEContext, msg):
    txID = msg["rrc-TransactionIdentifier"]
    if not ue.rrc_context.verify_transaction_id(txID):
        raise Exception("TXID Verification Failed")

    # Get the NAS payload if it is available
    core = msg["criticalExtensions"]["rrcConnectionResumeComplete-r13"]
    sub_type = "EMPTY"

    if "dedicatedInfoNAS-r13" in core and len(core["dedicatedInfoNAS-r13"]) > 0:
        sub_type = nas_sdu(ue, bytes.fromhex(core["dedicatedInfoNAS-r13"]))

    return sub_type


def handle_ul_dcch_ulInformationTransferMRDC_r15(ue: LTEContext, msg):
    # Transfer of measurement reports for 5G - skip
    pass


def handle_ul_dcch_scgFailureInformationNR_r15(ue: LTEContext, msg):
    # C.f. above, not required
    pass


def handle_ul_dcch_measReportAppLayer_r15(ue: LTEContext, msg):
    # C.f. above, not required
    pass


def handle_ul_dcch_failureInformation_r15(ue: LTEContext, msg):
    # Handover failure or RLC failure and PDCP duplication
    # again, not relevant for the security state
    pass


def handle_ul_dcch_ulDedicatedMessageSegment_r16(ue: LTEContext, msg):
    # Contains the UECapabilityInformation in multiple segments
    # which  are not security relevant for us.
    pass


def handle_ul_dcch_purConfigurationRequest_r16(ue: LTEContext, msg):
    # Periodic Uplink Reporting (not relevant for security)
    pass


def handle_ul_dcch_failureInformation_r16(ue: LTEContext, msg):
    # C.f. above, not required
    pass


def handle_ul_dcch_mcgFailureInformation_r16(ue: LTEContext, msg):
    # Instead of secondary cell group, this is the primary one
    # same as for the secondary, no information here
    pass


def handle_ul_dcch_ulInformationTransferIRAT_r16(ue: LTEContext, msg):
    # uplink transfer of information terminated by E-UTRAN but
    # specified by another RAT.
    pass
