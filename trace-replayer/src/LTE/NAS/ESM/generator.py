# -- Messages --
#
# ActivateDedicatedEPSBearerContextAccept [UE -> Network] (8.3.1):
# - acknowledge activation of a dedicated EPS bearer context associated with the same PDN
#
# ActivateDedicatedEPSBearerContextReject [UE -> Network] (8.3.2):
# - reject activation of a dedicated EPS bearer context
#
# ActivateDedicatedEPSBearerContextRequest [Network -> UE] (8.3.3):
# - request activation of a dedicated EPS bearer context associated with the same PDN
#
# ActivateDefaultEPSBearerContextAccept [UE -> Network] (8.3.4):
# - UE to the network to acknowledge activation of a default EPS bearer context.
#
# ActivateDefaultEPSBearerContextReject [UE -> Network] (8.3.5):
# - UE to the network to reject activation of a default EPS bearer context
#
# ActivateDefaultEPSBearerContextRequest [Network -> UE] (8.3.6):
# - request activation of a default EPS bearer context.
#
# BearerResourceAllocationReject [Network -> UE] (8.3.7)
# - dedicated bearer cannot be allocated
#
# BearerResourceAllocationRequest [UE -> Network] (8.3.8)
# - ask for dedicated bearer resource
#
# BearerResourceModificationReject [Network -> UE] (8.3.9)
# - reject modification of a dedicated bearer
#
# BearerResourceModificationRequest [UE -> Network] (8.3.10)
# - ask for modfication of dedicated bearer resource
#
# DeactivateEPSBearerContextAccept [UE -> Network] (8.3.11)
# - ACK on deactivation of EPS bearer context
#
# DeactivateEPSBearerContextRequest [Network -> UE] (8.3.12)
# - Request to deactivate a bearer context
#
# DummyMessage [UE <--> Network] (8.3.12A)
# - well just a placeholder
#
# ESMInformationRequest [Network -> UE] (8.3.13)
# - request APN, protocol info and more
#
# ESMInformationResponse [UE -> Network] (8.3.14)
# - APN, protoocl info
#
# ESM status [Network -> UE] (8.3.15)
# - error conditions
#
# Modify EPS bearer context accept [UE -> Network] (8.3.16)
# - ACK modification of an active bearer
#
# Modify EPS bearer context reject [UE -> Network] (8.3.17)
# - NACK modification of an active bearer
#
# Modify EPS bearer context request [Network -> UE] (8.3.18)
# - Req modification of EPS bearer
#
# Notification [Network -> UE] (8.3.18A)
# - Inform upper layers (error conditions and others)
#
# PDN Connectivity Reject [Network -> UE] (8.3.19)
# - reject the establishment of a PDN connection (PDN = Packet Data Network)
#
# PDN connectivity request [UE -> Network] (8.3.20)
# - Initiate the estab. of a PDN connection
#
# PDN disconnect reject [Network -> UE] (8.3.21)
# - reject the release of a PDN connection
#
# PDN disconnect request [UE -> Network] (8.3.22)
# - initiate release of a PDN connection
#
# Remote UE Report (ProSe - sidelink - not considered)
# Remote UE respone (PRoSe - sidelink - not considered)
#
# ESM Data Transport [UE <--> Network] (8.3.25)
# - carry user data in encapsulated format (User Data Container)


from context.lteue import LTEContext

from pycrate_mobile.TS24008_IE import ProtConfig, ProtConfigElt, APN, TFT
from pycrate_mobile.TS24301_ESM import (
    ESMActDefaultEPSBearerCtxtRequest,
    ESMActDediEPSBearerCtxtRequest,
    ESMBearerResourceAllocReject,
    ESMBearerResourceModifReject,
    ESMDeactEPSBearerCtxtRequest,
    ESMInformationRequest,
    ESMStatus,
    ESMModifyEPSBearerCtxtRequest,
    ESMNotification,
    ESMPDNConnectivityReject,
    ESMPDNDisconnectReject,
    ESMDummyMessage,
    ESMDataTransport
)
from pycrate_mobile.TS24301_IE import PDNAddr, EPSQoS

from context.lte.nas.sm import EPSBearer


# At least IPv4 and DNS
def build_protocol_configuration_options(ue: LTEContext) -> ProtConfig:

    # Get the session we are building for
    sess = ue.nas_context.get_active_eps_bearer()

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

# 8.3.3 - ActivateDedicatedEPSBearerContextRequest
def lte_dl_activate_dedicated_eps_bearer_context_request(ue: LTEContext):
    
    sess = ue.nas_context.get_active_eps_bearer()
    pti = sess.fresh_transaction_id()
    # XXX fix this
    # linked_bearer = sess.linked_eps_bearer_id
    
    msg = ESMActDediEPSBearerCtxtRequest()
    msg["ESMHeader"]["EPSBearerId"].set_val(sess.eps_bearer_id)
    msg["ESMHeader"]["PTI"].set_val(pti)  
    
    # Linked EPS bearer identity
    msg["LinkedEPSBearerId"].set_val(None)
    
    # EPS QoS
    qos = EPSQoS()
    qos["QCI"].set_val(1)
    msg["EPSQoS"].set_val({ "V": qos.to_bytes() })
    
    # TFT (Traffic Flow Template)
    tft = TFT()
    tft["Opcode"].set_val(0) # ignore it, easiest way out
    msg["TFT"].set_val({"V": tft.to_bytes()})
    
    return msg.to_bytes()

def lte_dl_activate_default_eps_bearer_context_request(ue: LTEContext):
    # 8.3.6 - ActivateDefaultEPSBearerContextRequest
    
    sess: EPSBearer = ue.nas_context.get_active_eps_bearer()
    
    msg = ESMActDefaultEPSBearerCtxtRequest()
    msg["ESMHeader"]["EPSBearerId"].set_val(sess.eps_bearer_id)
    msg["ESMHeader"]["PTI"].set_val(sess.fresh_transaction_id())  # No transaction ID for network-initiated
    
    # PDN address
    pdn_addr = PDNAddr()
    pdn_addr["Type"].set_val(sess.protocol)
    if sess.protocol == 1: # IPv4
        pdn_addr["Addr"].set_val(sess.ipv4_assignment)
    elif sess.protocol == 2: #IPv6
        pdn_addr["Addr"].set_val(sess.ipv6_assignment)
    elif sess.protocol == 3: # IPv4&6
        pdn_addr["Addr"].set_val(sess.ipv6_address + sess.ipv4_assignment)
        
    msg["PDNAddr"].set_val({"V": pdn_addr.to_bytes()})
    
    # APN (Access Point Name)
    apn = APN()
    apn.encode(sess.dnn_apn.decode("ascii"))
    msg["APN"].set_val({"V": apn.to_bytes()})
    
    # Protocol Configuration Options
    epo = build_protocol_configuration_options(ue)
    msg["ProtConfig"].set_val({"V": epo.to_bytes()})
    
    return msg.to_bytes()

def lte_dl_bearer_resource_allocation_reject(ue: LTEContext):
    # 8.3.7 - BearerResourceAllocationReject
    
    sess = ue.nas_context.get_active_eps_bearer()
    active_tx_id = sess.get_active_transaction_id()
    
    msg = ESMBearerResourceAllocReject()
    msg["ESMHeader"]["EPSBearerId"].set_val(sess.eps_bearer_id)
    msg["ESMHeader"]["PTI"].set_val(active_tx_id)
    
    # ESM cause
    msg["ESMCause"].set_val(38)  # Network failure
    
    return msg.to_bytes()

def lte_dl_bearer_resource_modification_reject(ue: LTEContext):
    # 8.3.9 - BearerResourceModificationReject
    
    sess = ue.nas_context.get_active_eps_bearer()
    active_tx_id = sess.get_active_transaction_id()
    
    msg = ESMBearerResourceModifReject()
    msg["ESMHeader"]["EPSBearerId"].set_val(sess.eps_bearer_id)
    msg["ESMHeader"]["PTI"].set_val(active_tx_id)
    
    # ESM cause
    msg["ESMCause"].set_val(38)  # Network failure
    
    return msg.to_bytes()

def lte_dl_deactivate_eps_bearer_context_request(ue: LTEContext):
    # 8.3.12 - DeactivateEPSBearerContextRequest
    
    sess = ue.nas_context.get_active_eps_bearer()
    
    msg = ESMDeactEPSBearerCtxtRequest()
    msg["ESMHeader"]["EPSBearerId"].set_val(sess.eps_bearer_id)
    msg["ESMHeader"]["PTI"].set_val(0)  # No transaction ID for network-initiated
    
    # ESM cause
    msg["ESMCause"].set_val(36)  # Regular deactivation
    
    return msg.to_bytes()

def lte_dl_dummy_message(ue: LTEContext):
    sess = ue.nas_context.get_active_eps_bearer()
    pti = sess.get_active_transaction_id()

    msg = ESMDummyMessage()
    msg["ESMHeader"]["EPSBearerId"].set_val(sess.eps_bearer_id)
    msg["ESMHeader"]["PTI"].set_val(pti)


def lte_dl_esm_information_request(ue: LTEContext):
    # 8.3.13 - ESMInformationRequest
    
    sess = ue.nas_context.get_active_eps_bearer()
    active_tx_id = sess.get_active_transaction_id()
    
    msg = ESMInformationRequest()
    msg["ESMHeader"]["EPSBearerId"].set_val(sess.eps_bearer_id)
    msg["ESMHeader"]["PTI"].set_val(active_tx_id)
    
    return msg.to_bytes()

def lte_dl_esm_status(ue: LTEContext):
    # 8.3.15 - ESM status
    
    sess = ue.nas_context.get_active_eps_bearer()
    
    msg = ESMStatus()
    msg["ESMHeader"]["EPSBearerId"].set_val(sess.eps_bearer_id)
    msg["ESMHeader"]["PTI"].set_val(0)  # No transaction
    
    # ESM cause
    msg["ESMCause"].set_val(43)  # Invalid EPS bearer identity
    
    return msg.to_bytes()

def lte_dl_modify_eps_bearer_context_request(ue: LTEContext):
    # 8.3.18 - Modify EPS bearer context request
    
    sess = ue.nas_context.get_active_eps_bearer()
    
    msg = ESMModifyEPSBearerCtxtRequest()
    msg["ESMHeader"]["EPSBearerId"].set_val(sess.eps_bearer_id)
    msg["ESMHeader"]["PTI"].set_val(0)  # No transaction ID for network-initiated
    
    # No mandatory IEs except header
    # Could add TFT, QoS, etc. as optional IEs
    
    return msg.to_bytes()

def lte_dl_notification(ue: LTEContext):
    # 8.3.18A - Notification
    
    # Get a new tx id
    sess = ue.nas_context.get_active_eps_bearer()
    active_tx_id = sess.get_active_transaction_id()
    
    msg = ESMNotification()
    msg["ESMHeader"]["EPSBearerId"].set_val(sess.eps_bearer_id)
    msg["ESMHeader"]["PTI"].set_val(active_tx_id)
    
    # Notification indicator
    msg["NotificationInd"].set_val({"V": b"\x00"})  # Default
    
    return msg.to_bytes()

def lte_dl_pdn_connectivity_reject(ue: LTEContext):
    # 8.3.18A - PDN Connectivity Reject
    
    sess = ue.nas_context.get_active_eps_bearer()
    active_tx_id = sess.get_active_transaction_id()
    
    msg = ESMPDNConnectivityReject()
    msg["ESMHeader"]["EPSBearerId"].set_val(0)  # No bearer ID
    msg["ESMHeader"]["PTI"].set_val(active_tx_id)
    
    # ESM cause
    msg["ESMCause"].set_val(27)  # Missing or unknown APN
    
    return msg.to_bytes()

def lte_dl_pdn_disconnect_reject(ue: LTEContext):
    # 8.3.21 - PDN disconnect reject
    
    sess = ue.nas_context.get_active_eps_bearer()
    active_tx_id = sess.get_active_transaction_id()
    
    msg = ESMPDNDisconnectReject()
    msg["ESMHeader"]["EPSBearerId"].set_val(sess.eps_bearer_id)
    msg["ESMHeader"]["PTI"].set_val(active_tx_id)
    
    # ESM cause
    msg["ESMCause"].set_val(35)  # PTI already in use
    
    return msg.to_bytes()

def lte_dl_pdn_data_tansport(ue: LTEContext, payl: bytes):
    sess = ue.nas_context.get_active_eps_bearer()
    active_tx_id = sess.get_active_transaction_id()
    
    msg = ESMDataTransport()
    msg["ESMHeader"]["EPSBearerId"].set_val(sess.eps_bearer_id)
    msg["ESMHeader"]["PTI"].set_val(active_tx_id)
    msg["UserData"].set_val({"V": payl })

    return msg.to_bytes()
    
# Add to the handlers dictionary
lte_dl_esm_handlers = {
    "ActivateDedicatedEPSBearerContextRequest": lte_dl_activate_dedicated_eps_bearer_context_request, # 8.3.3
    "ActivateDefaultEPSBearerContextRequest": lte_dl_activate_default_eps_bearer_context_request, # 8.3.6
    "BearerResourceAllocationReject": lte_dl_bearer_resource_allocation_reject, # 8.3.7
    "BearerResourceModificationReject": lte_dl_bearer_resource_modification_reject, # 8.3.9
    "DeactivateEPSBearerContextRequest": lte_dl_deactivate_eps_bearer_context_request, # 8.3.12
    "DummyMessage": lte_dl_dummy_message, # 8.3.12A
    "InformationRequest": lte_dl_esm_information_request, # 8.3.13
    "Status": lte_dl_esm_status, # 8.3.15
    "ModifyEPSBearerContextRequest": lte_dl_modify_eps_bearer_context_request, # 8.3.18
    "Notification": lte_dl_notification, # 8.3.18A
    "PDNConnectivityReject": lte_dl_pdn_connectivity_reject, # 8.3.19
    "PDNDisconnectReject": lte_dl_pdn_disconnect_reject, # 8.3.22
    "PDNDataTransport": lte_dl_pdn_data_tansport, # 8.3.25
}

def gen_nas_esm(ue: LTEContext, msg_type: str) -> bytes:
    handler = lte_dl_esm_handlers.get(msg_type, None)
    
    if handler is None:
        raise ValueError(f"No handler for LTE ESM message type {msg_type}")
        
    return handler(ue)