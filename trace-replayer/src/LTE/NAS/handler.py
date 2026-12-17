from context.lteue import LTEContext
from pycrate_mobile.TS24301_EMM import *
from pycrate_mobile.TS24301_EMM import EMMServiceRequest, EMMSecProtNASMessage

from LTE.NAS.EMM.handler import (
    handle_attach_complete,
    handle_attach_request,
    handle_authentication_failure,
    handle_authentication_response,
    handle_control_plane_service_request,
    handle_detach_accept_mt,
    handle_detach_request_mo,
    handle_emm_status,
    handle_extended_service_request,
    handle_guti_reallocation_complete,
    handle_identity_response,
    handle_security_mode_complete,
    handle_security_mode_reject,
    handle_service_request,
    handle_tracking_area_update_complete,
    handle_tracking_area_update_request,
    handle_uplink_generic_nas_transport,
    handle_uplink_nas_transport
)
from LTE.NAS.ESM.handler import esm_mapping


# Class Instance, function
nas_ul_handlers = {
    EMMAttachRequest: handle_attach_request,
    EMMAttachComplete: handle_attach_complete,
    EMMAuthenticationResponse: handle_authentication_response,
    EMMAuthenticationFailure: handle_authentication_failure,
    EMMSecurityModeComplete: handle_security_mode_complete,
    EMMSecurityModeReject: handle_security_mode_reject,
    EMMIdentityResponse: handle_identity_response,
    EMMGUTIReallocComplete: handle_guti_reallocation_complete,
    EMMServiceRequest: handle_service_request,
    EMMExtServiceRequest: handle_extended_service_request,
    EMMTrackingAreaUpdateRequest: handle_tracking_area_update_request,
    EMMTrackingAreaUpdateComplete: handle_tracking_area_update_complete,
    EMMDetachRequestMO: handle_detach_request_mo,
    EMMDetachAccept: handle_detach_accept_mt,
    EMMStatus: handle_emm_status,
    EMMULNASTransport: handle_uplink_nas_transport,
    EMMULGenericNASTransport: handle_uplink_generic_nas_transport,
    EMMCPServiceRequest: handle_control_plane_service_request,
}


# Dispatch the UL message to the handler that
# is responsible for processing
def nas_ul_handle(ue: LTEContext, message):
    # First unwrap the security header, if necessary
    if isinstance(message, EMMSecProtNASMessage):
        message = unwrap_nas_security(message)

    # Get the class instance
    msg_typ = type(message)

    handler = nas_ul_handlers.get(msg_typ, None)

    # Try the ESM handlers, since they might be right below
    if handler == None:
        handler = esm_mapping.get(msg_typ, None)

    # We are really not successful, raise now
    if handler == None:
        raise ValueError("No handler for this message")

    # Call the handler
    return handler(ue, message)


def unwrap_nas_security(msg: EMMSecProtNASMessage):
    # Name has changed, so use the index
    return msg[3]

