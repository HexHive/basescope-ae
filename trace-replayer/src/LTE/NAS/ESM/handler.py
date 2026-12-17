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
# PDN Connectivity Reject [Network -> UE] (8.3.18A)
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

from config.log_cfg import logger
from context.lteue import LTEContext
from pycrate_mobile.TS24301_EMM import *
from pycrate_mobile.TS24301_ESM import *
from pycrate_mobile.TS24008_IE import *

def store_configuration_options(ue: LTEContext, pco: ProtConfig):
    # Similar to 5G implementation but for LTE context
    sess = ue.nas_context.get_eps_bearer(ue.nas_context.active_eps_bearer)

    # Panic if the pco Prot is not PPP
    if pco["Prot"].get_val() != 0:
        raise ValueError("Only PPP is supported")

    # Read out the requested configuration options
    for opt in pco["Config"]:
        opt_type = opt["ID"].get_val()

        # Match the type (2 supported)
        if opt_type == 0x0D:  # DNS Server IPv4 Address Request
            sess.pco.append(0x0D)
        elif opt_type == 0x0A:  # IP address allocation via NAS signalling
            sess.pco.append(0x0A)
        else:
            logger.warning(f"Unknown PCO option {opt}")


# ActivateDedicatedEPSBearerContextAccept [UE -> Network]
def nas_ul_activate_dedicated_eps_bearer_context_accept(
    ue: LTEContext, msg: ESMActDediEPSBearerCtxtAccept
):
    # Extract header info
    bearer_id = msg['ESMHeader']['EPSBearerId'].get_val()
    # We discard the pti, since now its on us to set it (we req)
    _ = msg['ESMHeader']['PTI'].get_val() 
    
    # Find bearer context
    bearer = ue.nas_context.get_eps_bearer(bearer_id)
    if not bearer:
        logger.error(f"Bearer {bearer_id} not found")
    
    # Store protocol configuration options if present
    if not msg['ProtConfig'].get_trans():
        store_configuration_options(ue, msg['ProtConfig'])

    # Same for extended options
    if not msg['ExtProtConfig'].get_trans():
        store_configuration_options(ue, msg['ExtProtConfig'])
    
    # Discard Network based IP FLow Mobility (NBIFOM container)
    return "ESM-ActivateDedicatedEPSBearerContextAccept"


# ActivateDedicatedEPSBearerContextReject [UE -> Network]
def nas_ul_activate_dedicated_eps_bearer_context_reject(
    ue: LTEContext, msg: ESMActDediEPSBearerCtxtReject
):
    # Extract header info
    bearer_id = msg['ESMHeader']['EPSBearerId'].get_val()
    bearer = ue.nas_context.get_eps_bearer(bearer_id)

    if not bearer:
        logger.error(f"Bearer {bearer_id} not found")
    
    # Get cause
    esm_cause = msg['ESMCause'].get_val()
    logger.info(f"Dedicated bearer activation rejected with cause: {esm_cause}")
    
    # Store protocol configuration options if present
    if not msg['ProtConfig'].get_trans():
        store_configuration_options(ue, msg['ProtConfig'])

    if not msg['ExtProtConfig'].get_trans():
        store_configuration_options(ue, msg['ExtProtConfig'])
    
    return "ESM-ActivateDedicatedEPSBearerContextReject"


# ActivateDefaultEPSBearerContextAccept [UE -> Network]
def nas_ul_activate_default_eps_bearer_context_accept(
    ue: LTEContext, msg: ESMActDefaultEPSBearerCtxtAccept
):
    # Extract header info
    bearer_id = msg['ESMHeader']['EPSBearerId'].get_val()
    _ = msg['ESMHeader']['PTI'].get_val() 
    
    # Find or create bearer context
    bearer = ue.nas_context.get_eps_bearer(bearer_id)
    if not bearer:
        logger.error(f"Bearer {bearer_id} not found")
    
    # Store protocol configuration options if present
    if not msg['ProtConfig'].get_trans():
        store_configuration_options(ue, msg['ProtConfig'])
    if not msg['ExtProtConfig'].get_trans():
        store_configuration_options(ue, msg['ExtProtConfig'])
    
    return "ESM-ActivateDefaultEPSBearerContextAccept"


# ActivateDefaultEPSBearerContextReject [UE -> Network]
def nas_ul_activate_default_eps_bearer_context_reject(
    ue: LTEContext, msg: ESMActDefaultEPSBearerCtxtReject
):
    # Extract header info
    bearer_id = msg['ESMHeader']['EPSBearerId'].get_val()
    _ = msg['ESMHeader']['PTI'].get_val()

    # Find or create bearer context
    bearer = ue.nas_context.get_eps_bearer(bearer_id)
    if not bearer:
        logger.error(f"Bearer {bearer_id} not found")
    
    # Get cause
    esm_cause = msg['ESMCause'].get_val()
    logger.info(f"Default bearer activation rejected with cause: {esm_cause}")
    
    # Store protocol configuration options if present
    if not msg['ProtConfig'].get_trans():
        store_configuration_options(ue, msg['ProtConfig'])
    if not msg['ExtProtConfig'].get_trans():
        store_configuration_options(ue, msg['ExtProtConfig'])
    
    return "ESM-ActivateDefaultEPSBearerContextReject"


# BearerResourceAllocationRequest [UE -> Network]
def nas_ul_bearer_resource_allocation_request(
    ue: LTEContext, msg: ESMBearerResourceAllocRequest
):
    # Extract header info
    bearer_id = msg['ESMHeader']['EPSBearerId'].get_val()
    pti = msg['ESMHeader']['PTI'].get_val()
    
    # Store transaction ID
    bearer = ue.nas_context.get_eps_bearer(bearer_id)
    if not bearer:
        logger.error(f"Bearer {bearer_id} not found")
    
    bearer.set_transaction_id(pti)
    
    # Extract and store linked EPS bearer identity
    linked_eps_bearer_id = msg['LinkedEPSBearerId'].get_val()
    
    # Get traffic flow template
    tft = msg['TFAggregate']
    
    # Get QoS
    req_qos = msg['ReqQoS']
    
    # Store protocol configuration options if present
    if not msg['ProtConfig'].get_trans():
        store_configuration_options(ue, msg['ProtConfig'])
    
    return "ESM-BearerResourceAllocationRequest"


# BearerResourceModificationRequest [UE -> Network]
def nas_ul_bearer_resource_modification_request(
    ue: LTEContext, msg: ESMBearerResourceModifRequest
):
    # Extract header info
    bearer_id = msg['ESMHeader']['EPSBearerId'].get_val()
    pti = msg['ESMHeader']['PTI'].get_val()
    
    bearer = ue.nas_context.get_eps_bearer(bearer_id)
    if not bearer:
        logger.error(f"Bearer {bearer_id} not found")

    # Store transaction ID
    bearer.set_transaction_id(pti)
    
    # Extract and store linked EPS bearer identity
    linked_eps_bearer_id = msg['LinkedEPSBearerId'].get_val()
    
    # Get traffic flow template
    tft = msg['TFAggregate']
    
    # Store protocol configuration options if present
    if not msg['ProtConfig'].get_trans():
        store_configuration_options(ue, msg['ProtConfig'])
    
    return "ESM-BearerResourceModificationRequest"


# DeactivateEPSBearerContextAccept [UE -> Network]
def nas_ul_deactivate_eps_bearer_context_accept(
    ue: LTEContext, msg: ESMDeactEPSBearerCtxtAccept
):
    # Extract header info
    bearer_id = msg['ESMHeader']['EPSBearerId'].get_val()
    pti = msg['ESMHeader']['PTI'].get_val()
    
    # Find bearer context
    bearer = ue.nas_context.get_eps_bearer(bearer_id)
    if not bearer:
        logger.error(f"Bearer {bearer_id} not found")
    
    # Store protocol configuration options if present
    if not msg['ProtConfig'].get_trans():
        store_configuration_options(ue, msg['ProtConfig'])
    
    # Remove bearer from context
    ue.nas_context.remove_eps_bearer(bearer_id)
    
    return "ESM-DeactivateEPSBearerContextAccept"

# EPS Dummy Message [UE <--> Network]
def nas_ul_dummy_message(ue: LTEContext, msg: ESMDummyMessage):
    # This message has no contents, it is a placeholder
    return "ESM-DummyMessage"

# ESMInformationResponse [UE -> Network]
def nas_ul_esm_information_response(
    ue: LTEContext, msg: ESMInformationResponse
):
    # Extract header info
    bearer_id = msg['ESMHeader']['EPSBearerId'].get_val()
    pti = msg['ESMHeader']['PTI'].get_val()
    
    # Extract APN if present
    if not msg['APN'].get_trans():
        apn = msg['APN']['APN'].get_val()
        bearer = ue.nas_context.get_eps_bearer(bearer_id)
        if bearer:
            bearer.dnn_apn = apn[0][1]
    
    # Store protocol configuration options if present
    if not msg['ProtConfig'].get_trans():
        store_configuration_options(ue, msg['ProtConfig'])
    
    return "ESM-ESMInformationResponse"


# ModifyEPSBearerContextAccept [UE -> Network]
def nas_ul_modify_eps_bearer_context_accept(
    ue: LTEContext, msg: ESMModifyEPSBearerCtxtAccept
):
    # Extract header info
    bearer_id = msg['ESMHeader']['EPSBearerId'].get_val()
    pti = msg['ESMHeader']['PTI'].get_val()
    
    # Find bearer context
    bearer = ue.nas_context.get_eps_bearer(bearer_id)
    if not bearer:
        logger.error(f"Bearer {bearer_id} not found")
    
    # Store protocol configuration options if present
    if not msg['ProtConfig'].get_trans():
        store_configuration_options(ue, msg['ProtConfig'])
    if not msg['ExtProtConfig'].get_trans():
        store_configuration_options(ue, msg['ExtProtConfig'])
    
    return "ESM-ModifyEPSBearerContextAccept"


# ModifyEPSBearerContextReject [UE -> Network]
def nas_ul_modify_eps_bearer_context_reject(
    ue: LTEContext, msg: ESMModifyEPSBearerCtxtReject
):
    # Get cause
    esm_cause = msg['ESMCause'].get_val()
    logger.info(f"Bearer modification rejected with cause: {esm_cause}")
    
    # Store protocol configuration options if present
    if not msg['ProtConfig'].get_trans():
        store_configuration_options(ue, msg['ProtConfig'])
    if not msg['ExtProtConfig'].get_trans():
        store_configuration_options(ue, msg['ExtProtConfig'])
    
    return "ESM-ModifyEPSBearerContextReject"


# PDNConnectivityRequest [UE -> Network]
def nas_ul_pdn_connectivity_request(
    ue: LTEContext, msg: ESMPDNConnectivityRequest
):
    # Extract header info
    bearer_id = msg['ESMHeader']['EPSBearerId'].get_val()
    pti = msg['ESMHeader']['PTI'].get_val()
    
    # Create new bearer context
    bearer = ue.nas_context.new_eps_bearer(bearer_id)
    bearer.set_transaction_id(pti)
    
    # Extract and store PDN type
    if not msg['PDNType'].get_trans():
        pdn_type = msg['PDNType'].get_val()[0] # 1 -> IPv4; 2 -> IPv6; 3 -> DS
        bearer.protocol = pdn_type
    
    # Save APN for replies
    if not msg['APN'].get_trans():
        apn = msg['APN'].get_val()
        bearer.dnn_apn = apn[0][1]
    
    # Store protocol configuration options if present
    if not msg['ProtConfig'].get_trans():
        store_configuration_options(ue, msg['ProtConfig'])
    if not msg['ExtProtConfig'].get_trans():
        store_configuration_options(ue, msg['ExtProtConfig'])
    
    return "ESM-PDNConnectivityRequest"


# PDNDisconnectRequest [UE -> Network]
def nas_ul_pdn_disconnect_request(
    ue: LTEContext, msg: ESMPDNDisconnectRequest
):
    # Extract header info
    bearer_id = msg['ESMHeader']['EPSBearerId'].get_val()
    pti = msg['ESMHeader']['PTI'].get_val()
    
    # Extract linked bearer ID
    # linked_eps_bearer_id = msg['LinkedEPSBearerId'].get_val()
    
    # Store transaction ID
    bearer = ue.nas_context.get_eps_bearer(bearer_id)
    if bearer:
        bearer.set_transaction_id(pti)
    
    # Store protocol configuration options if present
    if not msg['ProtConfig'].get_trans():
        store_configuration_options(ue, msg['ProtConfig'])
    if not msg['ExtProtConfig'].get_trans():
        store_configuration_options(ue, msg['ExtProtConfig'])
    
    return "ESM-PDNDisconnectRequest"

def nas_ul_data_transport(ue: LTEContext, msg: ESMDataTransport):
    # User data is a buffer, lets throw it out
    buf = msg["UserData"].get_val()
    logger.info(f'Received buffer with user data: {buf}')

    return "ESM-DataTransport"
    

# LTE ESM handler mappings
esm_mapping = {
    ESMActDediEPSBearerCtxtAccept: nas_ul_activate_dedicated_eps_bearer_context_accept, # 8.3.1
    ESMActDediEPSBearerCtxtReject: nas_ul_activate_dedicated_eps_bearer_context_reject, # 8.3.2
    ESMActDefaultEPSBearerCtxtAccept: nas_ul_activate_default_eps_bearer_context_accept, # 8.3.4
    ESMActDefaultEPSBearerCtxtReject: nas_ul_activate_default_eps_bearer_context_reject, # 8.3.5
    ESMBearerResourceAllocRequest: nas_ul_bearer_resource_allocation_request, # 8.3.8
    ESMBearerResourceModifRequest: nas_ul_bearer_resource_modification_request, # 8.3.10
    ESMDeactEPSBearerCtxtAccept: nas_ul_deactivate_eps_bearer_context_accept, # 8.3.11
    ESMDummyMessage: nas_ul_dummy_message, # 8.3.12A
    ESMInformationResponse: nas_ul_esm_information_response, # 8.3.14
    ESMModifyEPSBearerCtxtAccept: nas_ul_modify_eps_bearer_context_accept, # 8.3.16
    ESMModifyEPSBearerCtxtReject: nas_ul_modify_eps_bearer_context_reject, # 8.3.17
    ESMPDNConnectivityRequest: nas_ul_pdn_connectivity_request, # 8.3.20
    ESMPDNDisconnectRequest: nas_ul_pdn_disconnect_request, # 8.3.22
    ESMDataTransport: nas_ul_data_transport, # 8.3.25
}

# Main Handler (dispatcher) for LTE ESM messages
def handle_nas_esm(ue: LTEContext, msg):
    handler = esm_mapping.get(type(msg))

    if handler:
        return handler(ue, msg)
    else:
        logger.error(f"Unhandled EPS Session Management message: {msg}")