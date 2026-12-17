"""
5GS session management messages

- PDU Session Establishment Accept 8.3.2
  - indicates successful establishment of a PDU session.
- PDU Session Establishment Reject 8.3.3
  - by the SMF to the UE and indicates unsuccessful establishment of a PDU session.
- PDU session authentication command 8.3.4
  - for authentication of the UE establishing the PDU session or of the UE participating in the PDU session.
- PDU session authentication result 8.3.6
  - indication of successful resutl of the UE participating in the PDU session.
- PDU session modification reject 8.3.8
 - indicates rejection of the PDU session modification request.
- PDU session modification command 8.3.9
 - command to indicated a modification a PDU session.
- PDU session release reject 8.3.13
 - indicates rejection of the PDU session release request.
- PDU session release command 8.3.14
 - indicate a release of a PDU session.
- Service-Level Authentication Command 8.3.17
    - specific service within an existing PDU session requires additional verification:
   - A premium video streaming service within a session.
   - A sensitive IoT service that demands a separate level of authorization.
   - Provides finer-grained control compared to general session-level authentication.

- 5GSM status 8.3.16
 - sent by SMF or UE to pass information on the status of the indicated PDU session
- report certain error conditions
- bi-directional
"""

from context.nrue import NRContext
from pycrate_mobile.TS24501_FGSM import *
from pycrate_mobile.TS24501_IE import *
from pycrate_mobile.TS24008_IE import ProtConfig, ProtConfigElt


# At least IPv4 and DNS
def build_protocol_configuration_options(ue: NRContext) -> ProtConfig:

    # Get the session we are building for
    sess = ue.nas_context.get_active_pdu_session()

    prot_cfg_ie = ProtConfig()

    # Read out the requested configuration options
    for opt in sess.pco:
        # Match the type
        if opt == 0x0D:  # DNS Server IPv4 Address Request
            prot_cfg_elt = ProtConfigElt()
            prot_cfg_elt["ID"].set_val(0x0D)
            prot_cfg_elt["Cont"].set_val(ue.nas_context.ipv4_dns_server0)
            prot_cfg_ie["Config"].append(prot_cfg_elt)

            prot_cfg_elt2 = ProtConfigElt()
            prot_cfg_elt2["ID"].set_val(0x0D)
            prot_cfg_elt2["Cont"].set_val(ue.nas_context.ipv4_dns_server1)
            prot_cfg_ie["Config"].append(prot_cfg_elt2)
        elif opt == 0xA:  # IP address allocation via NAS signalling
            # We do this by default, especially since this is not
            # put in a ProtConfigElt IE (for reasons that are not clear)
            pass
        else:
            raise ValueError(f"Unknown PCO option {opt}")

    # Consume all (clear the list)
    sess.pco.clear()

    return prot_cfg_ie


# All generators
def nas_dl_pdu_session_establishment_accept(ue: NRContext):

    # Get session (currently active)
    sess = ue.nas_context.get_active_pdu_session()
    active_tx_id = sess.get_active_transaction_id()

    # Set the header
    msg = FGSMPDUSessionEstabAccept()
    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(active_tx_id)

    # We have to create a QoS flow
    # and describe it before we add the rules
    qos_flow_desc = QoSFlowDesc()
    qos_flow = QoSFlow()
    qos_flow["QFI"].set_val(sess.qos_info[0].flow_id)
    qos_flow["OpCode"].set_val(1)  # Add
    qos_flow["E"].set_val(1)  # Parameters list included

    # Set the QoS flow parameters
    qos_flow_param = QoSFlowParam()
    # We just set the simple QoS ID 9, which is non-GBR (guaranteed bit rate)
    qos_flow_param["Type"].set_val(1)  # 5GQI parameter type
    qos_flow_param["Content"].set_val(sess.qos_info[0].fqi)  # Non-GBR

    qos_flow["Params"].append(qos_flow_param)

    # Now the QoS rules for all flows
    # Luckily, the standard is nice and tells us what to do :)
    # C.f. TS 23.501 5.7.1.3
    qos_rule_seq = QoSRules()

    qos_rule = QoSRule()
    qos_rule["ID"].set_val(sess.qos_info[0].qos_rule_id)
    qos_rule["DQR"].set_val(1)  # Want to be default
    qos_rule["OpCode"].set_val(1)  # Add
    qos_rule["NumPktFilters"].set_val(1)  # One default

    qos_rule["Precedence"].set_trans(False)
    qos_rule["Precedence"].set_val(sess.qos_info[0].precedence)  # Default

    # Set the flow (that is specified later in the flow description)
    qos_rule["Flow"].set_trans(False)
    qos_rule["Flow"]["QFI"].set_val(sess.qos_info[0].flow_id)
    qos_rule["Flow"]["Segregation"].set_val(sess.qos_info[0].flow_seggregation)

    pkt_filt_lst = PktFilterAdd()
    pkt_filt_lst["Id"].set_val(sess.qos_info[0].packet_filter_id)  # Default
    pkt_filt_lst["Dir"].set_val(sess.qos_info[0].packet_filter_direction)  # Default
    pkt_filt_lst["Len"].set_val(1)  # One filter

    # Now the content... which is the match-all rule
    comp = PktFilterComp()
    comp["Type"].set_val(sess.qos_info[0].packet_filter_type)

    # Plug it together
    pkt_filt_lst["PktFilter"].append(comp)
    qos_rule["PktFilterList"].append(pkt_filt_lst)
    qos_rule_seq.append(qos_rule)

    # Put it into the message
    msg["QoSRules"].set_val({"V": qos_rule_seq.to_bytes()})

    # Provide a default AMBR (Aggregate Maximum Bit Rate)
    ambr = SessAMBR()
    ambr["DLUnit"].set_val(5)  # 256 kbps
    ambr["ULUnit"].set_val(5)  # 256 kbps
    ambr["DL"].set_val(62500)  # x 256 kbps = 16 Gbps
    ambr["UL"].set_val(62500)
    msg["SessAMBR"].set_trans(False)
    msg["SessAMBR"].set_val({"V": ambr.to_bytes()})
    # WARNING: We have to do to_bytes and so on - OR NOT?

    # PDU address
    pdu_addr = PDUAddress()
    pdu_addr["SI6LLA"].set_val(0)  # No link local
    pdu_addr["Type"].set_val(1)  # IPv4
    pdu_addr["Addr"].set_val(sess.ipv4_assignment)
    msg["PDUAddress"].set_trans(False)
    msg["PDUAddress"].set_val({"V": pdu_addr.to_bytes()})

    # Protocol Configuration Options
    # It must be able to at least handle DNS and IPv4/IPv6
    epo = build_protocol_configuration_options(ue)
    msg["ExtProtConfig"].set_val({"V": epo.to_bytes()})

    # DNN
    dnn = APN()
    dnn.encode(sess.dnn_apn)
    msg["DNN"].set_trans(False)
    msg["DNN"].set_val({"V": dnn.to_bytes()})

    # SSC mode.  Set the wrapper's V DIRECTLY -- msg["SSCMode"] is a one-child envelope
    # (V), so the obvious-looking `set_val(SSCMode().get_val())` handed it the TWO-element
    # list [spare, value] and pycrate assigned V = spare = 0, silently dropping the value.
    # "Selected SSC mode" is mandatory in this message and 0 is reserved (24.501 9.11.4.16
    # defines only 1-3), so every accept we built drew 5GSM STATUS cause 96 "Invalid
    # mandatory information" -- and because the write was a no-op, sess.ssc_mode had no
    # effect at all.  Same idiom as the DNN block above.
    msg["SSCMode"].set_trans(False)
    msg["SSCMode"].set_val({"V": sess.ssc_mode})

    # SNSSAI
    snssai = SNSSAI()
    snssai["SST"].set_val(ue.rrc_context.static.snssai[0])
    msg["SNSSAI"].set_trans(False)
    msg["SNSSAI"].set_val({"V": snssai.to_bytes()})

    # We do not encrypt SM messages usually
    return msg.to_bytes()


def nas_dl_pdu_session_establishment_reject(ue: NRContext):
    # Set PTI, PDUSessID and cause
    sess = ue.nas_context.get_active_pdu_session()
    active_tx_id = sess.get_active_transaction_id()

    # Create the message
    msg = FGSMPDUSessionEstabReject()
    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(active_tx_id)
    msg["5GSMCause"].set_val({"V": b"\x6F"})  # Protocol error, unspecified

    return msg.to_bytes()


def nas_dl_pdu_auth_command(ue: NRContext):
    msg = FGSMPDUSessionAuthentCommand()

    sess = ue.nas_context.get_active_pdu_session()
    sess_tx_id = sess.fresh_transaction_id()

    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(sess_tx_id)

    # Put an EAP message
    eap = EAP()
    eap["Code"].set_val(4)  # Request
    eap["Ident"].set_val(1)  # Arbitrary
    eap["Len"].set_val(4)  # Arbitrary
    eap["Data"].set_val(b"")  # Arbitrary

    msg["EAPMsg"] = {"V": eap.to_bytes()}

    return msg.to_bytes()


def nas_dl_pdu_auth_result(ue: NRContext):
    msg = FGSMPDUSessionAuthentResult()

    sess = ue.nas_context.get_active_pdu_session()
    active_tx_id = sess.get_active_transaction_id()

    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(active_tx_id)

    # Omit optional fields
    return msg.to_bytes()


def nas_dl_pdu_release_reject(ue: NRContext):
    # Similar to establishment reject
    sess = ue.nas_context.get_active_pdu_session()
    active_tx_id = sess.get_active_transaction_id()

    # Create the message
    msg = FGSMPDUSessionReleaseReject()
    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(active_tx_id)
    msg["5GSMCause"].set_val({"V": b"\x26"})  # Network Failure

    return msg.to_bytes()


def nas_dl_pdu_release_command(ue: NRContext):
    sess = ue.nas_context.get_active_pdu_session()
    sess_tx_id = sess.fresh_transaction_id()

    # Create the message
    msg = FGSMPDUSessionReleaseCommand()
    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(sess_tx_id)
    msg["5GSMCause"].set_val({"V": b"\x64"})  # Conditional IE error

    return msg.to_bytes()


def nas_dl_service_level_auth_command(ue: NRContext):
    sess = ue.nas_context.get_active_pdu_session()
    sess_tx_id = sess.fresh_transaction_id()

    # Create the message
    msg = FGSMServiceLevelAuthCommand()
    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(sess_tx_id)

    # SLAA Container
    # TODO: Read the spec about SLAA
    # slaa = ServiceLevelAAContainer()

    # from pycrate_mobile.TS24501_IE import _ServiceLevelDeviceID

    # slaa_param = ServiceLevelAAParam()
    # slaa_dev_id = _ServiceLevelDeviceID()
    # slaa_dev_id["Val"] = "1234567890"  # Arbitrary

    # slaa_param["Type"] = 1  # Device ID
    # slaa_param["Param"] = slaa_dev_id.to_bytes()

    # slaa["SLParam"] = {"V": slaa_param.to_bytes()}
    # msg["ServiceLevelAAContainer"] = slaa.to_bytes()

    return msg.to_bytes()


def nas_dl_5gsm_status(ue: NRContext):
    sess = ue.nas_context.get_active_pdu_session()
    sess_tx_id = sess.fresh_transaction_id()

    # Create the message
    msg = FGSMStatus()
    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(sess_tx_id)

    # Status error
    msg["5GSMCause"].set_val({"V": b"\x1C"})  # Insufficient resources

    return msg.to_bytes()


def nas_dl_pdu_session_modification_command(ue: NRContext):
    sess = ue.nas_context.get_active_pdu_session()
    new_tx_id = sess.fresh_transaction_id()

    # This is rather open-ended, so we will not change anything
    # and just provide a cause
    msg = FGSMPDUSessionModifCommand()
    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(new_tx_id)
    msg["5GSMCause"].set_val({"V": b"\x64"})  # Conditional IE error

    return msg.to_bytes()


def nas_dl_pdu_session_modification_reject(ue: NRContext):
    sess = ue.nas_context.get_active_pdu_session()
    active_tx_id = sess.get_active_transaction_id()

    msg = FGSMPDUSessionModifReject()
    msg["5GSMHeader"]["PDUSessID"].set_val(sess.pdu_session_id)
    msg["5GSMHeader"]["PTI"].set_val(active_tx_id)
    msg["5GSMCause"].set_val({"V": b"\x26"})  # Network Failure

    return msg.to_bytes()


# Dispatch the DL message to the handler that
# is responsible for processing
def gen_nas_sm(ue: NRContext, msg_type: str) -> bytes:
    handler = nas_dl_sm_handlers.get(msg_type, None)

    if handler == None:
        raise ValueError(f"No handler for this message type {msg_type}")

    # Call the handler and get the message
    # Luckily, we do not have nested payloads
    return handler(ue)


# Class Instance, function
nas_dl_sm_handlers = {
    "PDUSessionEstablishmentAccept": nas_dl_pdu_session_establishment_accept,
    "PDUSessionEstablishmentReject": nas_dl_pdu_session_establishment_reject,
    "PDUSessionAuthenticationCommand": nas_dl_pdu_auth_command,
    "PDUSessionModificationCommand": nas_dl_pdu_session_modification_command,
    "PDUSessionModificationReject": nas_dl_pdu_session_modification_reject,
    "PDUSessionAuthenticationResult": nas_dl_pdu_auth_result,
    "PDUSessionReleaseReject": nas_dl_pdu_release_reject,
    "PDUSessionReleaseCommand": nas_dl_pdu_release_command,
    "ServiceLevelAuthenticationCommand": nas_dl_service_level_auth_command,
    "Status": nas_dl_5gsm_status,
}
