"""
5GS session management messages

- PDU Session Establishment Request 8.3.1
  - initiate the establishment of a PDU session.
- PDU session authentication complete 8.3.5
  - indicates acceptance of the PDU session authentication
- PDU Session Modification Request 8.3.7
  - request a modification of an existing PDU session.
- PDU session modification complete 8.3.10
  - indicates acceptance of the PDU session modification.
- PDU session modification command reject 8.3.11
  - indicates rejection of the PDU session modification command.
- PDU Session Release Request 8.3.12
  - request the release of a PDU session.
- PDU sessionn release complete 8.3.15
  - indicates acceptance of the PDU session release (for PDU session release command).
- Service-level authentication complete 8.3.18
  - indicates acceptance of the service-level authentication command.

- 5GSM status 8.3.16
 - sent by SMF or UE to pass information on the status of the indicated PDU session
- report certain error conditions
- bi-directional
"""

from config.log_cfg import logger
from context.nrue import NRContext
from pycrate_mobile.NAS5G import *
from pycrate_mobile.TS24501_FGSM import *
from pycrate_mobile.TS24501_IE import *


def store_configuration_options(ue: NRContext, pco: ProtConfig):

    sess = ue.nas_context.get_pdu_session(ue.nas_context.active_pdu_session)

    # Panic if the pco Prot is not PPP
    if pco["Prot"].get_val() != 0:
        raise ValueError("Only PPP is supported")

    # Read out the requested configuration options
    # The library does not parse the payloads, so
    # we will consider the types only
    for opt in pco["Config"]:
        opt_type = opt["ID"].get_val()

        # Match the type (2 supported)
        if opt_type == 0x0D:  # DNS Server IPv4 Address Request
            sess.pco.append(0x0D)
        elif opt_type == 0x0A:  # IP address allocation via NAS signalling
            sess.pco.append(0x0A)
        else:
            # SKIP, do not raise.  PCO is an open, extensible container and a real
            # network ignores options it does not implement -- it does not drop the
            # session request carrying them.  Raising here aborted the whole UL NAS
            # Transport (nas_sdu() turns any exception into "INVAL"), so the UE's
            # PDU Session Establishment Request was discarded over an option we simply
            # had no branch for.
            #
            # MEASURED on this modem: the very first request carries IPCP (0x8021) with
            # Primary/Secondary DNS Server Address, which is ordinary UE behaviour and
            # was enough to lose the message.  Same class of self-inflicted wall as the
            # DNN check in NR/NAS/MM/handler.py -- and worse under mutation, where a
            # fuzzed PCO would take 5GSM session tracking down with it.
            logger.info("unhandled PCO option 0x%04x -- ignoring", opt_type)


# PDU Session Establishment Request 8.3.1
def nas_ul_pdu_session_establishment_request(
    ue: NRContext, msg: FGSMPDUSessionEstabRequest
):
    # Discard integrity protection data rate (not used)
    # for both UL and DL

    # Get PDU session ID and Procedure Transaction ID from 5GSM header
    # They are mandatory fields, so we can expect them
    hdr = msg["5GSMHeader"]
    pdu_session_id = hdr["PDUSessID"].get_val()
    pti = hdr["PTI"].get_val()

    # Store the session in the UE context for later reference
    sess = ue.nas_context.new_pdu_session(pdu_session_id)
    sess.set_transaction_id(pti)

    # PDU session type, SSC mode and 5GSM caps
    # are optional fields, so let's check if they are present

    if not msg["PDUSessType"].get_trans():
        pdu_type: int = msg["PDUSessType"]["PDUSessType"]["Value"].get_val()

        # Store to select the right address for the reply
        sess.pdu_session_type = pdu_type

    if not msg["SSCMode"].get_trans():
        ssc_mode: int = msg["SSCMode"]["SSCMode"]["Value"].get_val()
        sess.ssc_mode = ssc_mode

    if not msg["5GSMCap"].get_trans():
        caps = msg["5GSMCap"]["5GSMCap"].get_val()
        sess.caps = caps

        # Warn, if at least one is supported
        for c in caps:
            if c == 1:
                logger.error("At least one 5GSM capability is supported (unexpected)")

    # Extended Protocol Configuration Options (EPCO)
    if not msg["ExtProtConfig"].get_trans():
        store_configuration_options(ue, msg["ExtProtConfig"]["ProtConfig"])

    return "SM-PDUSessionEstablishmentRequest"


# PDU session authentication complete 8.3.5
def nas_ul_pdu_session_authentication_complete(
    ue: NRContext, msg: FGSMPDUSessionAuthentComplete
):
    # Get PDU session ID and Procedure Transaction ID from 5GSM header
    pdu_session_id = msg["5GSMHeader"]["PDUSessID"].get_val()
    pti = msg["5GSMHeader"]["PTI"].get_val()

    # Find the session in the UE context
    sess = ue.nas_context.get_pdu_session(pdu_session_id)
    if not sess:
        logger.error(f"Session {pdu_session_id} not found")
    if sess.get_active_transaction_id() != pti:
        logger.error(f"Inv TxID (exp: {sess.get_active_transaction_id()}, got: {pti})")

    # Get the optional ePCO
    if not msg["ExtProtConfig"].get_trans():
        store_configuration_options(ue, msg["ExtProtConfig"]["ProtConfig"])

    return "SM-PDUSessionAuthenticationComplete"


# PDU Session Modification Request 8.3.7
def nas_ul_pdu_session_modification_request(
    ue: NRContext, msg: FGSMPDUSessionModifRequest
):
    # Handling should be basically the same as for the establishment request
    # except for the fact that we have to check if the session exists

    # Get PDU session ID and Procedure Transaction ID from 5GSM header
    pdu_session_id = msg["5GSMHeader"]["PDUSessID"].get_val()
    pti = msg["5GSMHeader"]["PTI"].get_val()

    # Find the session in the UE context
    sess = ue.nas_context.get_pdu_session(pdu_session_id)
    if not sess:
        logger.error(f"Session {pdu_session_id} not found")

    # Store the session in the UE context for later reference
    sess.set_transaction_id(pti)

    # PDU session type, SSC mode and 5GSM caps
    # are optional fields, so let's check if they are present

    if not msg["5GSMCap"].get_trans():
        caps = msg["5GSMCap"]["5GSMCap"].get_val()
        sess.caps = caps

    if not msg["ExtProtConfig"].get_trans():
        store_configuration_options(ue, msg["ExtProtConfig"]["ProtConfig"])

    # TODO: Read into the PortMgmtInfoContainer and ServiceLevelAAContainer
    if not msg["PortMgmtInfoContainer"].get_trans():
        raise NotImplementedError("PortMgmtInfoContainer not supported")

    return "SM-PDUSessionModificationRequest"


# PDU session modification complete 8.3.10
def nas_ul_pdu_session_modification_complete(
    ue: NRContext, msg: FGSMPDUSessionModifComplete
):
    # Get PDU session ID and Procedure Transaction ID from 5GSM header
    pdu_session_id = msg["5GSMHeader"]["PDUSessID"].get_val()
    pti = msg["5GSMHeader"]["PTI"].get_val()

    # Find the session in the UE context
    sess = ue.nas_context.get_pdu_session(pdu_session_id)
    if not sess:
        logger.error(f"Session {pdu_session_id} not found")
    if sess.get_active_transaction_id() != pti:
        logger.error(f"Inv TxID (exp: {sess.get_active_transaction_id()}, got: {pti})")

    # Get the optional ePCO
    if not msg["ExtProtConfig"].get_trans():
        store_configuration_options(ue, msg["ExtProtConfig"]["ProtConfig"])

    if not msg["PortMgmtInfoContainer"].get_trans():
        raise NotImplementedError("PortMgmtInfoContainer not supported")

    return "SM-PDUSessionModificationComplete"


# PDU session modification command reject 8.3.11
def nas_ul_pdu_session_modification_command_reject(
    ue: NRContext, msg: FGSMPDUSessionModifCommandReject
):
    pdu_session_id = msg["5GSMHeader"]["PDUSessID"].get_val()
    pti = msg["5GSMHeader"]["PTI"].get_val()

    # WARN: We should set the active transaction ID to the read value

    # Find the session in the UE context
    sess = ue.nas_context.get_pdu_session(pdu_session_id)
    sess.set_transaction_id(pti)

    # Get the Protocol Configuration Options, if they exist
    if not msg["ExtProtConfig"].get_trans():
        store_configuration_options(ue, msg["ExtProtConfig"]["ProtConfig"])

    return "SM-PDUSessionModificationCommandReject"


# PDU Session Release Request 8.3.12
def nas_ul_pdu_session_release_request(
    ue: NRContext, msg: FGSMPDUSessionReleaseRequest
):
    # Just acknowledge it, but no further action is required

    pdu_session_id = msg["5GSMHeader"]["PDUSessID"].get_val()
    pti = msg["5GSMHeader"]["PTI"].get_val()

    # Find the session in the UE context
    sess = ue.nas_context.get_pdu_session(pdu_session_id)
    if not sess:
        logger.error(f"Session {pdu_session_id} not found")
    if sess.get_active_transaction_id() != pti:
        logger.error(f"Inv TxID (exp: {sess.get_active_transaction_id()}, got: {pti})")

    return "SM-PDUSessionReleaseRequest"


# PDU sessionn release complete 8.3.15
def nas_ul_pdu_session_release_complete(
    ue: NRContext, msg: FGSMPDUSessionReleaseComplete
):
    # Same as for the release request, just acknowledge it

    pdu_session_id = msg["5GSMHeader"]["PDUSessID"].get_val()
    pti = msg["5GSMHeader"]["PTI"].get_val()

    # Find the session in the UE context
    sess = ue.nas_context.get_pdu_session(pdu_session_id)
    if not sess:
        logger.error(f"Session {pdu_session_id} not found")
    if sess.get_active_transaction_id() != pti:
        logger.error(f"Inv TxID (exp: {sess.get_active_transaction_id()}, got: {pti})")

    return "SM-PDUSessionReleaseComplete"


# Service-level authentication complete 8.3.18
def nas_ul_service_level_authentication_complete(
    ue: NRContext, msg: FGSMServiceLevelAuthComplete
):
    # No action required, just acknowledge
    pdu_session_id = msg["5GSMHeader"]["PDUSessID"].get_val()
    pti = msg["5GSMHeader"]["PTI"].get_val()

    # Find the session in the UE context
    sess = ue.nas_context.get_pdu_session(pdu_session_id)
    if not sess:
        logger.error(f"Session {pdu_session_id} not found")
    if sess.get_active_transaction_id() != pti:
        logger.error(f"Inv TxID (exp: {sess.get_active_transaction_id()}, got: {pti})")

    return "SM-ServiceLevelAuthenticationComplete"

# Service-level authentication complete 8.3.18
def nas_ul_sm_status(
    ue: NRContext, msg: FGSMStatus
):
    logger.info("FGSM STATUS")
    # No action required, just acknowledge
    pdu_session_id = msg["5GSMHeader"]["PDUSessID"].get_val()
    pti = msg["5GSMHeader"]["PTI"].get_val()
    logger.info(f"FGSM GOT IDS: {pti} {pdu_session_id}")

    # Find the session in the UE context
    sess = ue.nas_context.get_pdu_session(pdu_session_id)
    if not sess:
        logger.error(f"Session {pdu_session_id} not found")
    if sess.get_active_transaction_id() != pti:
        logger.error(f"Inv TxID (exp: {sess.get_active_transaction_id()}, got: {pti})")

    logger.info("DONE")

    return "SM-Status"

mapping = {
    FGSMPDUSessionEstabRequest: nas_ul_pdu_session_establishment_request,
    FGSMPDUSessionAuthentComplete: nas_ul_pdu_session_authentication_complete,
    FGSMPDUSessionModifRequest: nas_ul_pdu_session_modification_request,
    FGSMPDUSessionModifComplete: nas_ul_pdu_session_modification_complete,
    FGSMPDUSessionModifCommandReject: nas_ul_pdu_session_modification_command_reject,
    FGSMPDUSessionReleaseRequest: nas_ul_pdu_session_release_request,
    FGSMPDUSessionReleaseComplete: nas_ul_pdu_session_release_complete,
    FGSMServiceLevelAuthComplete: nas_ul_service_level_authentication_complete,
    FGSMStatus: nas_ul_sm_status,
}


# Main Handler (dispatcher)
def handle_nas_sm(ue: NRContext, msg):
    handler = mapping.get(type(msg))

    if handler:
        return handler(ue, msg)
    else:
        logger.error(f"Unhandled Session Management message: {msg}")
