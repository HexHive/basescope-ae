"""
HANDLER (UE -> AMF)

5GS Mobility Management (5GMM) messages
- Authentication Response 8.2.2
  - deliver a calculated authentication response to the network.
- Authentication Failure 8.2.4
  - indicate that authentication of the network has failed.
- Registration Request 8.2.6 (huge)
- Registration Complete 8.2.8
- UL NAS Transport 8.2.10 (not handled)
  - transport message payload and associated information to the AMF.
- De-Registration Request 8.2.12 (UE-initiated)
- De-Registration Accept 8.2.15 (AMF-initiated)
- Service Request 8.2.16
  - request the establishment of an N1 NAS signalling connection, establishment of user-plane resources for PDU session or both
- Configuration Update Complete 8.2.20
- Identity Response 8.2.22
  - provide the requested identity.
- Notification Response 8.2.24
  - notify the failure to initiate the service request procedure as a response of notification.
- Security Mode Complete 8.2.26
  - respond to the security mode command.
- Security Mode Reject 8.2.27
  - indicate that the corresponding security mode command has been rejected.
- Control Plane Service request 8.2.30
  - when UE is using CIoT Optimizations (not relevant)
- Network slice-specific authentication complete 8.2.32
  - indicates acceptance of the NETWORK SLICE-SPECIFIC AUTHENTICATION COMMAND message.


SECURITY PROTECTED 5GS NAS message 8.2.28
-> Wrapper for actual Plain NAS message
-> Bi-directional
-> Not a message type!

- 5GMM Status 8.2.29
  - sent by AMF or UE at any time to report certain error conditions.
  - bi-directional

--> What is NAS Transport? <--
Not directly for the internet.
E.g. carrying application-layer messages like SMS,
authentication requests, or signaling messages used in service-specific
contexts. Control or application data but for the networks AMF
"""

from pycrate_mobile.TS24501_IE import *
from pycrate_mobile.TS24501_FGMM import (
    FGMMAuthenticationResponse,
    FGMMAuthenticationFailure,
    FGMMRegistrationRequest,
    FGMMRegistrationComplete,
    FGMMULNASTransport,
    FGMMMODeregistrationRequest,
    FGMMMTDeregistrationAccept,
    FGMMServiceRequest,
    FGMMConfigurationUpdateComplete,
    FGMMIdentityResponse,
    FGMMNotificationResponse,
    FGMMSecurityModeComplete,
    FGMMSecurityModeReject,
    FGMMStatus,
    FGMMNetworkSliceSpecAuthComplete,
)

from context.nrue import NRContext
from config.log_cfg import logger

# 8.2.2
# deliver a calculated authentication response to the network.
def nas_ul_authentication_response(ue: NRContext, msg: FGMMAuthenticationResponse):
    # Clear UE T3560 timer (omitted here for now)

    # Verify MAC from UE (RES* to match our xRES*)
    res = msg["RES"]["V"].get_val()
    if res != ue.nas_context.xres_star:
        return "MM-AuthenticationResponse-INVAL"
        # raise ValueError("Authentication failed")

    ue.nas_context.authenticated = True

    # EAP is omitted here for now
    return "MM-AuthenticationResponse"


# 8.2.4
# indicate that authentication of the network has failed.
def nas_ul_authentication_failure(ue: NRContext, msg: FGMMAuthenticationFailure):
    # Just provide the cause, but we dont care
    cause = msg["5GMMCause"].get_val()
    # logger.debug(f"Authentication failure cause: {cause}")

    ue.nas_context.authenticated = False

    return "MM-AuthenticationFailure"


# 8.2.6
# Registration Request
def nas_ul_registration_request(ue: NRContext, msg: FGMMRegistrationRequest):

    # KSI must match, otherwise we cannot process
    ksi = msg["NAS_KSI"]["NAS_KSI"]

    # Check that it matches the expected value
    ksi_tsc = ksi["TSC"].get_val()  # Should be 0
    ksi_val = ksi["Value"].get_val()

    # FIXME: We have to get the right handling of the KSI  and TSC!
    if ksi_val != ue.nas_context.key_set_identifier and ksi_tsc != 0:
        raise ValueError("Invalid KSI value")

    # The mobile identity is omitted here for now (we assume it is correct)
    # Anyways, we already have the SUPI and know which UE we are talking to
    # Could be SUCI, SUPI, GUTI, IMEI, IMEISV or anonymous
    # --> In fact, this is the most critical part of the registration request
    # --> And we can skip it due to our implementation setup

    # Security Capability is optional, but we have to keep track
    # of the supported algorithms for authentication
    sec_cap_vec: UESecCap = msg["UESecCap"]["UESecCap"].get_val()

    # RINMR: Retransmission of Initial NAS Message Request
    # If we request this, we don't want to rederive the keys
    if not ue.nas_context.rinmr:
        # It is 32 bits, so we have to save it in our context
        ue.nas_context.supported_security_algos = sec_cap_vec

        # Select the Security Ciphering and Integrity Protection Algorithms
        ue.nas_context.configure_security_algos()
        ue.derive_nas_keys()

    # Check registration type (should be initial, otherwise we will just panic)
    reg_type: FGSRegType = msg["5GSRegType"]["5GSRegType"]
    if reg_type["Value"].get_val() != 1:
        raise ValueError("Invalid registration type")

    # The 5GMM Capability is usually included and we should track that
    # to know what the UE is capable of (this is a variable length vector)
    if not msg["5GMMCap"].get_trans():
        ue_cap: FGMMCap = msg["5GMMCap"]["5GMMCap"].get_val()

        # We cannot really do anything with it but restrict our message types
        # to whatever the UE supports (e.g. ProSe, V2X, etc. are usually not supported)
        if not ue.nas_context.rinmr:
            ue.nas_context.ue_mm_capabilities = ue_cap

    # The conditions under which the UE is sending a Payload Container are very
    # unlikely (interworking with other networks), so we will just raise when it
    # is not empty (for reference c.f. 24.501 8.2.6.18)
    from NR.NAS.handler import nas_ul_handle

    msg_type = ""

    # Payload Container = 21 (for Registration Request)
    payl_cont = msg[21]

    if not payl_cont.get_trans():
        # However, here we go
        msg_type += nas_ul_handle(ue, payl_cont)

    # NAS Message Container can be received in the registration request, if the UE
    # is already registered and needs to send some additional information
    # However, it can only contain SERVICE REQUEST or CONTROL PLANE SERVICE REQUEST
    # NAS Container = 26

    nas_cont = msg[26]
    if not nas_cont.get_trans():
        # We will just provide it for now
        # raise ValueError("NAS Container not supported - c.f. 24.501 9.11.3.33 :)")
        logger.debug(f"WARN EXTRA: NAS Container: {nas_cont.show()}")

    # EPSNASContainer = 18
    eps_nas_cont = msg[18]
    if not eps_nas_cont.get_trans():
        # We will just provide it for now
        # raise ValueError("EPS NAS Container not supported - c.f. 24.501")
        logger.debug(f"WARN EXTRA: EPS NAS Container: {eps_nas_cont.show()}")

    # We have to check the security capabilities and UE capabilities
    if ue.nas_context.rinmr:
        if sec_cap_vec != ue.nas_context.supported_security_algos:
            raise ValueError("Security capabilities do not match")
        if ue_cap != ue.nas_context.ue_mm_capabilities:
            raise ValueError("UE capabilities do not match")

        # Check complete, we can reset the flag
        ue.nas_context.rinmr = False

    return "MM-RegistrationRequest"


# 8.2.8
# Registration Complete
def nas_ul_registration_complete(ue: NRContext, msg: FGMMRegistrationComplete):
    # Only informative, we dont have to do anything here
    return "MM-RegistrationComplete"


# 8.2.10
# UL NAS Transport
def nas_ul_nas_transport(ue: NRContext, msg: FGMMULNASTransport):


    if not msg["DNN"].get_trans():
        # Get the DNN, if present
        dnn = msg["DNN"]["DNN"].decode()

        # ADOPT the UE's DNN rather than rejecting it.  This used to
        # `raise ValueError("DNN does not match")`, and that one line silently disabled
        # the entire 5GSM layer:
        #
        # nas_sdu() catches every exception out of this chain and returns ("INVAL", None),
        # so raising here discards the WHOLE UL NAS Transport -- including the
        # PayloadContainer below, which is what calls handle_nas_sm() ->
        # new_pdu_session(pdu_session_id).  With that skipped, active_pdu_session stays -1
        # and get_active_pdu_session() fabricates a session with the sentinel id 99
        # ("will not be used in practice").  Every DL 5GSM message we build is then
        # addressed to PDU session 99, which the UE has never heard of, so it drops all of
        # them.
        #
        # MEASURED: under the `ims` profile the UE's first session asks for DNN "IMS"
        # while this context is configured apn="internet" (from AT+CGDCONT), so the
        # mismatch fires on the very first PDU Session Establishment Request.  In the
        # QUECTEL model learned through this path, NO 5GSM input has a non-EPSILON reply
        # in ANY of the 164 states -- that inertness is an artefact of this check rather
        # than modem behaviour.
        #
        # Rejecting is doubly wrong for a FUZZING network: we play the AMF, and a mutated
        # DNN would take session tracking down with it -- a self-inflicted coverage wall
        # exactly where the fuzzer is trying to reach.  Follow the UE.
        if dnn and dnn != ue.nas_context.apn:
            logger.info("UL DNN %r != configured apn %r -- adopting the UE's",
                        dnn, ue.nas_context.apn)
            ue.nas_context.apn = dnn

    from NR.NAS.SM.handler import handle_nas_sm

    sm_type = ""

    # Get the container and handle it
    # PayloadContainer = 3
    nas_cont = msg[3]
    if not nas_cont.get_trans():
        sm_type = handle_nas_sm(ue, nas_cont)

    return f"MM-ULNASTransport{f'-{sm_type}' if sm_type else ''}"


# 8.2.12
# De-Registration Request (UE-initiated)
def nas_ul_deregistration_request(ue: NRContext, msg: FGMMMODeregistrationRequest):
    # Check the KSI
    ksi = msg["NAS_KSI"]["NAS_KSI"]
    ksi_tsc = ksi["TSC"].get_val()  # Should be 0
    ksi_val = ksi["Value"].get_val()

    if ksi_val != ue.nas_context.ksi and ksi_tsc != 0:
        raise ValueError("Invalid KSI value")

    # Check the cause
    cause = msg["5GMMCause"].get_val()
    # logger.debug(f"De-Registration cause: {cause}")

    # I think we cannot do anything here, just acknowledge
    mobile_id = msg["5GSID"].get_val()
    # logger.debug(f"Mobile Identity: {mobile_id}")

    return "MM-DeRegistrationRequest"


# 8.2.15
# Mobile Termination De-Registration Accept
def nas_ul_deregistration_accept(ue: NRContext, msg: FGMMMTDeregistrationAccept):
    # It is empty, we dont have to do anything :)
    return "MM-MTDeregistrationAccept"


# 8.2.16
# Service Request
def nas_ul_service_request(ue: NRContext, msg: FGMMServiceRequest):

    # Get KSI, Service Type, and SID
    ksi = msg["NAS_KSI"]["NAS_KSI"]
    ksi_tsc = ksi["TSC"].get_val()
    ksi_val = ksi["Value"].get_val()

    # Set the KSI
    ue.nas_context.key_set_identifier = ksi_val
    ue.nas_context.tsc = ksi_tsc

    # Get the service type
    service_type = msg["ServiceType"].get_val()
    # logger.debug(f"Service Type: {service_type}")

    # TODO: There could be more IEs that turn out to be important
    # but we don't have a sample message to check
    return "MM-ServiceRequest"


def nas_ul_configuration_update_complete(
    ue: NRContext, msg: FGMMConfigurationUpdateComplete
):
    # message type is informative, we dont have to do anything
    return "MM-ConfigurationUpdateComplete"


def nas_ul_identity_response(ue: NRContext, msg: FGMMIdentityResponse):
    sid = msg["5GSID"].get_val()
    logger.debug(f"Identity Response: {sid}")
    # Apart from the ID, we dont get any more information

    # NOTE: Including sanity checks that a specific ID is not allowed
    # could be included here to prevent privacy leaks

    return "MM-IdentityResponse"


def nas_ul_notification_response(ue: NRContext, msg: FGMMNotificationResponse):
    # The PDU Session Status is only used for non-3GPP access
    # so we can ignore it here
    return "MM-NotificationResponse"


def nas_ul_security_mode_complete(ue: NRContext, msg: FGMMSecurityModeComplete):
    # The message is informative, we dont have to do anything

    # Check the IMEISV
    (id_type, imeisv) = msg["IMEISV"]["5GSID"].decode()

    if id_type != FGSIDTYPE.IMEISV or imeisv != ue.nas_context.imeisv:
        logger.critical(f"Got IMEISV {imeisv} but expected {ue.nas_context.imeisv}")
        raise ValueError("IMEISV does not match")

    # Handle the possibly contained message (in the NAS container)
    contained_msg = msg[2]

    # Recursive consume with nas_ul_handle
    from NR.NAS.handler import nas_ul_handle

    nas_ul_handle(ue, contained_msg)

    return "MM-SecurityModeComplete"


def nas_ul_security_mode_reject(ue: NRContext, msg: FGMMSecurityModeReject):
    # The message is informative, we dont have to do anything
    cause = msg["5GMMCause"].get_val()
    # logger.debug(f"Security Mode Reject Cause: {cause}")

    return "MM-SecurityModeReject"


def nas_ul_5gmm_status(ue: NRContext, msg: FGMMStatus):
    # The message is informative, we dont have to do anything
    cause = msg["5GMMCause"].get_val()
    # logger.debug(f"5GMM Status Cause: {cause}")

    return "MM-5GMMStatus"


def nas_ul_network_slice_specific_auth_command(
    ue: NRContext, msg: FGMMNetworkSliceSpecAuthComplete
):
    # We don't check the S-NSSAI, but we could
    return "MM-NetworkSliceSpecificAuthCommand"
