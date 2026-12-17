from pycrate_mobile.NAS import parse_NAS5G
from context.nrue import NRContext
from NR.NAS.SM.generator  import build_protocol_configuration_options

from pycrate_mobile.TS24501_FGSM import (
    FGSMPDUSessionEstabAccept,
    FGSMPDUSessionEstabReject,
    FGSMPDUSessionAuthentCommand,
    FGSMPDUSessionAuthentResult,
    FGSMPDUSessionReleaseReject,
    FGSMPDUSessionReleaseCommand,
    FGSMServiceLevelAuthCommand,
    FGSMStatus,
    FGSMPDUSessionModifCommand,
    FGSMPDUSessionModifReject,
)

def nas_dl_fill_pdu_session_establishment_accept(
    ue: NRContext, msg: FGSMPDUSessionEstabAccept, kw: dict
) -> FGSMPDUSessionEstabAccept:
    if not kw["mod_any"]:
        return msg

    # Set active session from ctxt
    sess = ue.nas_context.get_active_pdu_session()
    active_tx_id = sess.get_active_transaction_id()
    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(active_tx_id)

    # Set protocol config options
    epo = build_protocol_configuration_options(ue)
    msg["ExtProtConfig"].set_val({"V": epo.to_bytes()})

    # Rest can be changed arbitrarily
    return msg


def nas_dl_fill_pdu_session_establishment_reject(
    ue: NRContext, msg: FGSMPDUSessionEstabReject, kw: dict
) -> FGSMPDUSessionEstabReject:
    if not kw["mod_any"]:
        return msg
    
    # Set ctxt
    sess = ue.nas_context.get_active_pdu_session()
    active_tx_id = sess.get_active_transaction_id()
    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(active_tx_id)
    msg["5GSMCause"].set_val(None)  # Protocol error, unspecified
    msg["5GSMCause"].set_val({"V": b"\x26"})  # Protocol error, unspecified

    return msg


def nas_dl_fill_pdu_auth_command(
    ue: NRContext, msg: FGSMPDUSessionAuthentCommand, kw: dict
) -> FGSMPDUSessionAuthentCommand:
    if not kw['mod_any']:
        return msg

    sess = ue.nas_context.get_active_pdu_session()
    sess_tx_id = sess.fresh_transaction_id()

    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(sess_tx_id)

    return msg


def nas_dl_fill_pdu_auth_result(
    ue: NRContext, msg: FGSMPDUSessionAuthentResult, kw: dict
) -> FGSMPDUSessionAuthentResult:
    # No security context specific message field
    return msg


def nas_dl_fill_pdu_release_reject(
    ue: NRContext, msg: FGSMPDUSessionReleaseReject, kw: dict
) -> FGSMPDUSessionReleaseReject:
    if not kw['mod_any']:
        return msg

    sess = ue.nas_context.get_active_pdu_session()
    active_tx_id = sess.get_active_transaction_id()
    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(active_tx_id)

    return msg


def nas_dl_fill_pdu_release_command(
    ue: NRContext, msg: FGSMPDUSessionReleaseCommand, kw: dict
) -> FGSMPDUSessionReleaseCommand:
    if not kw['mod_any']:
        return msg

    sess = ue.nas_context.get_active_pdu_session()
    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)

    # PTI 0 = "no procedure transaction identity assigned".  This drive always sends the
    # Release Command NETWORK-INITIATED -- nothing here answers a UE PDU Session Release
    # Request -- and 24.501 6.3.3 has the network use PTI 0 for its own procedures; a PTI
    # is echoed only when the command ANSWERS a UE-initiated one.
    #
    # This used to send sess.get_active_transaction_id(), i.e. whatever transaction the
    # session happened to be on -- measured as 11, because fresh_transaction_id() rotates
    # by +10 from the UE's 1.  The modem rejected it with 5GSM STATUS cause 47 "PTI
    # mismatch": it has no transaction 11, so the release was never processed.
    msg["5GSMHeader"]["PTI"].set_val(0)

    return msg


def nas_dl_fill_service_level_auth_command(
    ue: NRContext, msg: FGSMServiceLevelAuthCommand, kw: dict
) -> FGSMServiceLevelAuthCommand:
    if not kw['mod_any']:
        return msg

    sess = ue.nas_context.get_active_pdu_session()
    active_tx_id = sess.get_active_transaction_id()
    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(active_tx_id)

    return msg


def nas_dl_fill_5gsm_status(
    ue: NRContext, msg: FGSMStatus, kw: dict
) -> FGSMStatus:
    if not kw['mod_any']:
        return msg

    sess = ue.nas_context.get_active_pdu_session()
    active_tx_id = sess.get_active_transaction_id()
    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(active_tx_id)

    return msg


def nas_dl_fill_pdu_session_modification_command(
    ue: NRContext, msg: FGSMPDUSessionModifCommand, kw: dict
) -> FGSMPDUSessionModifCommand:
    if not kw['mod_any']:
        return msg

    sess = ue.nas_context.get_active_pdu_session()
    active_tx_id = sess.get_active_transaction_id()
    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(active_tx_id)

    return msg


def nas_dl_fill_pdu_session_modification_reject(
    ue: NRContext, msg: FGSMPDUSessionModifReject, kw: dict
) -> FGSMPDUSessionModifReject:
    if not kw['mod_any']:
        return msg

    sess = ue.nas_context.get_active_pdu_session()
    active_tx_id = sess.get_active_transaction_id()
    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(active_tx_id)

    return msg

nas_dl_sm_fillers = {
    FGSMPDUSessionEstabAccept: nas_dl_fill_pdu_session_establishment_accept,
    FGSMPDUSessionEstabReject: nas_dl_fill_pdu_session_establishment_reject,
    FGSMPDUSessionAuthentCommand: nas_dl_fill_pdu_auth_command,
    FGSMPDUSessionAuthentResult: nas_dl_fill_pdu_auth_result,
    FGSMPDUSessionReleaseReject: nas_dl_fill_pdu_release_reject,
    FGSMPDUSessionReleaseCommand: nas_dl_fill_pdu_release_command,
    FGSMServiceLevelAuthCommand: nas_dl_fill_service_level_auth_command,
    FGSMStatus: nas_dl_fill_5gsm_status,
    FGSMPDUSessionModifCommand: nas_dl_fill_pdu_session_modification_command,
    FGSMPDUSessionModifReject: nas_dl_fill_pdu_session_modification_reject,
}

def fill_nas_sm(ue: NRContext, sm_payload: bytes, **kw):
    # kw: dict for considering NAS SM message filling

    # Steps:
    # 1. parse & change fields
    #   - possibly add missing fields
    #   - or otherwise replace them
    # 2. put the message back together

    # Use the default parser
    msg, _ = parse_NAS5G(sm_payload, inner=True, null_cipher=True)

    # if isinstance(msg, FGSMSecProtNASMessage):
    #    msg = msg[3]

    filler = nas_dl_sm_fillers.get(type(msg), None)

    if filler == None:
        return None

    # Fill and return
    return filler(ue, msg, kw)
