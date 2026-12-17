from context.nrue import NRContext
from pycrate_mobile.TS24501_FGMM import *
from NR.NAS.MM.handler import (
    nas_ul_authentication_response,
    nas_ul_authentication_failure,
    nas_ul_registration_request,
    nas_ul_registration_complete,
    nas_ul_nas_transport,
    nas_ul_deregistration_request,
    nas_ul_deregistration_accept,
    nas_ul_service_request,
    nas_ul_configuration_update_complete,
    nas_ul_identity_response,
    nas_ul_notification_response,
    nas_ul_security_mode_complete,
    nas_ul_security_mode_reject,
    nas_ul_5gmm_status,
    nas_ul_network_slice_specific_auth_command,
)


# Class Instance, function
nas_ul_handlers = {
    FGMMAuthenticationResponse: nas_ul_authentication_response,
    FGMMAuthenticationFailure: nas_ul_authentication_failure,
    FGMMRegistrationRequest: nas_ul_registration_request,
    FGMMRegistrationComplete: nas_ul_registration_complete,
    FGMMULNASTransport: nas_ul_nas_transport,
    FGMMMODeregistrationRequest: nas_ul_deregistration_request,
    FGMMMTDeregistrationAccept: nas_ul_deregistration_accept,
    FGMMServiceRequest: nas_ul_service_request,
    FGMMConfigurationUpdateComplete: nas_ul_configuration_update_complete,
    FGMMIdentityResponse: nas_ul_identity_response,
    FGMMNotificationResponse: nas_ul_notification_response,
    FGMMSecurityModeComplete: nas_ul_security_mode_complete,
    FGMMSecurityModeReject: nas_ul_security_mode_reject,
    FGMMStatus: nas_ul_5gmm_status,
    FGMMNetworkSliceSpecAuthComplete: nas_ul_network_slice_specific_auth_command,
}


# Dispatch the UL message to the handler that
# is responsible for processing
def nas_ul_handle(ue: NRContext, message):
    # First unwrap the security header, if necessary
    if isinstance(message, FGMMSecProtNASMessage):
        unwrapped_message = unwrap_nas_security(message)
    else:
        unwrapped_message = message

    # Get the class instance
    msg_typ = type(unwrapped_message)

    handler = nas_ul_handlers.get(msg_typ, None)

    if handler == None:
        raise ValueError("No handler for this message")

    # Call the handler (also return the original message)
    return handler(ue, unwrapped_message), message


def unwrap_nas_security(msg: FGMMSecProtNASMessage):
    # Name has changed, so use the index
    return msg[3]
