from pycrate_asn1dir import RRCNR
from context.nrue import NRContext
from pycrate_asn1rt.asnobj import ASN1Obj
from NR.RRC.generator import RRCChannel


def fill_rrc(ue: NRContext, rrc_ch: int, rrc_payload: bytes, nas_payload: bytes, **kw):
    # kw: dict of our options that we consider for RRC message filling
    # Prerequisite:
    #   - We already have a working packet, we just want to fill
    #     it with our things.
    # Steps:
    #   - For this, we parse it, change the fields, and deparse
    #       - The neat part about this is that we can fill the fields
    #         easily, since we already have everything in place.
    #       - If the field does not exist, where we could put our things
    #         into, we just create the entire heierarchy up until the point
    #         until we can insert.

    # 1. Parse it and 2. modify it in the handler
    msg = None
    new_msg = None

    if rrc_ch == RRCChannel.DL_CCCH:
        msg = RRCNR.NR_RRC_Definitions.DL_CCCH_Message
        msg.from_uper(rrc_payload)
        new_msg, new_msg_struct  = fill_dl_ccch(ue, msg, **kw)
    elif rrc_ch == RRCChannel.BCCH_DL_SCH:
        msg = RRCNR.NR_RRC_Definitions.BCCH_DL_SCH_Message
        msg.from_uper(rrc_payload)
        new_msg, new_msg_struct  = fill_bcch_dl_sch(ue, msg, **kw)
    elif rrc_ch == RRCChannel.DL_DCCH:
        msg = RRCNR.NR_RRC_Definitions.DL_DCCH_Message
        msg.from_uper(rrc_payload)
        new_msg, new_msg_struct  = fill_dl_dcch(ue, msg, nas_payload, **kw)
    elif rrc_ch == RRCChannel.PCCH:
        msg = RRCNR.NR_RRC_Definitions.PCCH_Message
        msg.from_uper(rrc_payload)
        new_msg, new_msg_struct = fill_dl_pcch(ue, msg, **kw)
    elif rrc_ch == RRCChannel.BCCH_BCH:
        msg = RRCNR.NR_RRC_Definitions.BCCH_BCH_Message
        msg.from_uper(rrc_payload)
        new_msg, new_msg_struct  = fill_dl_bcch_bch(ue, msg, **kw)
    else:
        raise ValueError(f"Unsupported RRC Channel: {rrc_ch}")

    # 3. Done, we can return
    return new_msg, new_msg_struct 


def fill_dl_ccch(ue: NRContext, msg: ASN1Obj, **kw):
    choice_opt = msg.get_val_at(["message", "c1"])
    if "rrcSetup" in choice_opt:
        return fill_dl_ccch_rrc_setup(ue, msg, **kw)
    elif "rrcReject" in choice_opt:
        return fill_dl_ccch_rrc_reject(ue, msg, **kw)
    else:
        raise ValueError(f"Unsupported message type for DL CCCH!")


def fill_dl_ccch_rrc_setup(ue: NRContext, msg: ASN1Obj, **kw):
    if not kw["mod_any"]:
        return msg.to_uper(), msg._to_jval()

    cell_group_id_path = [
        "message",
        "c1",
        "rrcSetup",
        "criticalExtensions",
        "rrcSetup",
        "masterCellGroup",
        "CellGroupConfig",
        "cellGroupId",
    ]
    msg.set_val_at(cell_group_id_path, ue.rrc_context.static.cell_group_id)

    tx_id_path = ["message", "c1", "rrcSetup", "rrc-TransactionIdentifier"]
    msg.set_val_at(tx_id_path, ue.rrc_context.get_next_transaction_id())

    return msg.to_uper(), msg._to_jval()


def fill_dl_ccch_rrc_reject(ue: NRContext, msg: ASN1Obj, **kw):
    # No context specific fields
    return msg.to_uper(), msg._to_jval()


def fill_bcch_dl_sch(ue: NRContext, msg: ASN1Obj, **kw):
    choice_opt = msg.get_val_at(["message", "c1"])
    if "systemInformationBlockType1" in choice_opt:
        return fill_bcch_dl_sch_sib1(ue, msg, **kw)
    elif "systemInformation" in choice_opt:
        return fill_bcch_dl_sch_system_information(ue, msg, **kw)
    else:
        raise ValueError(f"Unsupported message type for BCCH DL SCH")


def fill_bcch_dl_sch_sib1(ue: NRContext, msg: ASN1Obj, **kw):
    if not kw["mod_any"]:
        return msg.to_uper(), msg._to_jval()

    # This one is very important to be filled correctly
    # Access cellAccessRelatedInfo
    plmn_identity_info_list_path = [
        "message",
        "c1",
        "systemInformationBlockType1",
        "cellAccessRelatedInfo",
        "plmn-IdentityInfoList", 0
    ]

    # Set cellIdentity
    cell_identity_path = plmn_identity_info_list_path + ["cellIdentity"]
    msg.set_val_at(
        cell_identity_path,
        (int(ue.rrc_context.static.nr_cell_identity), 36),
    )

    # Set cellReservedForOperatorUse
    reserved_use_path = plmn_identity_info_list_path + ["cellReservedForOperatorUse"]
    msg.set_val_at(reserved_use_path, 'notReserved')

    # Access plmn-IdentityList[0]
    plmn_identity_path = plmn_identity_info_list_path + ["plmn-IdentityList", 0]

    # Set mcc
    mcc_path = plmn_identity_path + ["mcc"]
    msg.set_val_at(mcc_path, list(map(int, list(ue.rrc_context.static.mcc))))

    # Set mnc
    mnc_path = plmn_identity_path + ["mnc"]
    msg.set_val_at(mnc_path, list(map(int, list(ue.rrc_context.static.mnc))))

    # Set trackingAreaCode
    tac_path = plmn_identity_info_list_path + ["trackingAreaCode"]
    msg.set_val_at(tac_path, (int(ue.rrc_context.static.tac), 24))

    return msg.to_uper(), msg._to_jval()


def fill_bcch_dl_sch_system_information(ue: NRContext, msg: ASN1Obj, **kw):
    if not kw["mod_any"]:
        return msg.to_uper(), msg._to_jval()

    # We simplify for now and let arbitrary things pass through
    return msg.to_uper(), msg._to_jval()


def fill_dl_dcch(ue: NRContext, msg: ASN1Obj, nas_payl: bytes, **kw):
    choice_opt = msg.get_val_at(["message", "c1"])
    if "rrcReconfiguration" in choice_opt:
        return fill_dl_dcch_rrc_reconfiguration(ue, msg, **kw)
    elif "rrcResume" in choice_opt:
        return fill_dl_dcch_rrc_resume(ue, msg, **kw)
    elif "rrcRelease" in choice_opt:
        return fill_dl_dcch_rrc_release(ue, msg, **kw)
    elif "rrcReestablishment" in choice_opt:
        return fill_dl_dcch_rrc_reestablishment(ue, msg, **kw)
    elif "securityModeCommand" in choice_opt:
        return fill_dl_dcch_securitymodecommand(ue, msg, **kw)
    elif "ueCapabilityEnquiry" in choice_opt:
        return fill_dl_dcch_ueCapabilityEnquiry(ue, msg, **kw)
    elif "dlInformationTransfer" in choice_opt:
        return fill_dl_dcch_dlInformationTransfer(ue, msg, nas_payl, **kw)
    elif "ueInformationRequest-r16" in choice_opt:
        return fill_dl_dcch_ueInformationReq(ue, msg, **kw)
    elif "counterCheck" in choice_opt:
        return fill_dl_dcch_counter_check(ue, msg, **kw)


def fill_dl_dcch_rrc_reconfiguration(ue: NRContext, msg: ASN1Obj, **kw):
    if not kw["mod_any"]:
        return msg.to_uper(), msg._to_jval()

    tx_id_path = ["message", "c1", "rrcReconfiguration", "rrc-TransactionIdentifier"]
    msg.set_val_at(tx_id_path, ue.rrc_context.get_next_transaction_id())

    return msg.to_uper(), msg._to_jval()


def fill_dl_dcch_rrc_resume(ue: NRContext, msg: ASN1Obj, **kw):
    if not kw["mod_any"]:
        return msg.to_uper(), msg._to_jval()

    tx_id_path = ["message", "c1", "rrcResume", "rrc-TransactionIdentifier"]
    msg.set_val_at(tx_id_path, ue.rrc_context.get_next_transaction_id())

    return msg.to_uper(), msg._to_jval()


def fill_dl_dcch_rrc_release(ue: NRContext, msg: ASN1Obj, **kw):
    if not kw["mod_any"]:
        return msg.to_uper(), msg._to_jval()

    tx_id_path = ["message", "c1", "rrcRelease", "rrc-TransactionIdentifier"]
    msg.set_val_at(tx_id_path, ue.rrc_context.get_next_transaction_id())

    full_rnti_path = [
        "message",
        "c1",
        "rrcRelease",
        "criticalExtensions",
        "rrcRelease",
        "suspendConfig",
        "fullI-RNTI",
    ]
    msg.set_val_at(
        full_rnti_path, 
        (ue.rrc_context.static.full_i_rnti, 40)
    )

    short_rnti_path = [
        "message",
        "c1",
        "rrcRelease",
        "criticalExtensions",
        "rrcRelease",
        "suspendConfig",
        "shortI-RNTI",
    ]
    msg.set_val_at(
        short_rnti_path, 
        (ue.rrc_context.static.full_i_rnti, 24)

    )

    ncc_path = [
        "message",
        "c1",
        "rrcRelease",
        "criticalExtensions",
        "rrcRelease",
        "suspendConfig",
        "nextHopChainingCount",
    ]
    msg.set_val_at(ncc_path, ue.nas_context.ncc)

    return msg.to_uper(), msg._to_jval()


def fill_dl_dcch_rrc_reestablishment(ue: NRContext, msg: ASN1Obj, **kw):
    if not kw["mod_any"]:
        return msg.to_uper(), msg._to_jval()

    tx_id_path = ["message", "c1", "rrcReestablishment", "rrc-TransactionIdentifier"]
    msg.set_val_at(tx_id_path, ue.rrc_context.get_next_transaction_id())

    ncc_path = [
        "message",
        "c1",
        "rrcReestablishment",
        "criticalExtensions",
        "rrcReestablishment",
        "nextHopChainingCount",
    ]
    msg.set_val_at(ncc_path, ue.nas_context.ncc)

    return msg.to_uper(), msg._to_jval()


def fill_dl_dcch_securitymodecommand(ue: NRContext, msg: ASN1Obj, **kw):
    if not kw["mod_any"]:
        return msg.to_uper(), msg._to_jval()

    tx_id_path = ["message", "c1", "securityModeCommand", "rrc-TransactionIdentifier"]
    msg.set_val_at(tx_id_path, ue.rrc_context.get_next_transaction_id())

    nea_path = [
        "message",
        "c1",
        "securityModeCommand",
        "criticalExtensions",
        "securityModeCommand",
        "securityConfigSMC",
        "securityAlgorithmConfig",
        "cipheringAlgorithm",
    ]
    msg.set_val_at(nea_path, "nea" + str(ue.rrc_context.selected_enc_algo))

    nia_path = [
        "message",
        "c1",
        "securityModeCommand",
        "criticalExtensions",
        "securityModeCommand",
        "securityConfigSMC",
        "securityAlgorithmConfig",
        "integrityProtAlgorithm",
    ]
    msg.set_val_at(nia_path, "nia" + str(ue.rrc_context.selected_int_algo))

    return msg.to_uper(), msg._to_jval()


def fill_dl_dcch_ueCapabilityEnquiry(ue: NRContext, msg: ASN1Obj, **kw):
    if not kw["mod_any"]:
        return msg.to_uper(), msg._to_jval()

    tx_id_path = ["message", "c1", "ueCapabilityEnquiry", "rrc-TransactionIdentifier"]
    msg.set_val_at(tx_id_path, ue.rrc_context.get_next_transaction_id())

    return msg.to_uper(), msg._to_jval()


def fill_dl_dcch_dlInformationTransfer(
    ue: NRContext, msg: ASN1Obj, nas_payl: bytes, **kw
):
    tx_id_path = ["message", "c1", "dlInformationTransfer", "rrc-TransactionIdentifier"]
    msg.set_val_at(tx_id_path, ue.rrc_context.get_next_transaction_id())


    # Fill in the context of the upper messages
    nas_path = [
        "message",
        "c1",
        "dlInformationTransfer",
        "criticalExtensions",
        "dlInformationTransfer",
        "dedicatedNAS-Message",
    ]
    try:
        msg.set_val_at(nas_path, nas_payl)
    except Exception as e:
        print(f"[!] pycrate created an invalid ASN.1 message it seems: {e}")


    return msg.to_uper(), msg._to_jval()

def fill_dl_dcch_ueInformationReq(ue: NRContext, msg: ASN1Obj, **kw):
    if not kw["mod_any"]:
        return msg.to_uper(), msg._to_jval()

    # Set tx ident
    tx_id_path = ["message", "c1", "ueInformationRequest-r16", "rrc-TransactionIdentifier"]
    msg.set_val_at(tx_id_path, ue.rrc_context.get_next_transaction_id())

    return msg.to_uper(), msg._to_jval()

def fill_dl_dcch_counter_check(ue: NRContext, msg: ASN1Obj, **kw):
    # Skip any modification, if not required
    if not kw["mod_any"]:
        return msg.to_uper(), msg._to_jval()

    # Set only transaction ID
    # since this one is context specific

    tx_id_path = ["message", "c1", "counterCheck", "rrc-TransactionIdentifier"]
    msg.set_val_at(tx_id_path, ue.rrc_context.get_next_transaction_id())

    # modification done
    return msg.to_uper(), msg._to_jval()


def fill_dl_pcch(ue: NRContext, msg: ASN1Obj, **kw):
    choice_opt = msg.get_val_at(["message", "c1"])

    if "paging" in choice_opt:
        return fill_dl_pcch_paging(ue, msg, **kw)
    else:
        raise ValueError(f"Unexpected message type for PCCH")


def fill_dl_pcch_paging(ue: NRContext, msg: ASN1Obj, **kw):
    if not kw["mod_any"]:
        return msg.to_uper(), msg._to_jval()

    # Set identity for paging to the correct one
    tmsi_path = [
        "message",
        "c1",
        "paging",
        "pagingRecordList",
        0,
        "ue-Identity",
        "ng-5G-S-TMSI",
    ]
    msg.set_val_at(tmsi_path, (ue.nas_context.tmsi, 48))

    return msg.to_uper(), msg._to_jval()


def fill_dl_bcch_bch(ue: NRContext, msg: ASN1Obj, **kw):
    if not kw["mod_any"]:
        return msg.to_uper(), msg._to_jval()

    # Nothing to change
    return msg.to_uper(), msg._to_jval()
