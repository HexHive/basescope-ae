# C.f. TS 24.301

# EPS mobility management messages
#
# --> Attach Accept: [Network -> UE] -- tell that attach request has been accepted (8.2.1)
# --> Attach Complete: [UE -> Network] -- response to Attach accept (8.2.2)
# --> Attach Reject: [Network -> UE] -- tell UE that its request is rejected (8.2.3)
# --> Attach Request: [UE -> Network] -- perform an attach procedure (8.2.4)
# --> Authentication failure: [UE -> Network] -- tell taht the authentication failed (8.2.5)
# --> Authentication rejct: [Network -> UE] -- tell the UE that procedure has failed (8.2.6)
#                                           -- the UE should abort all activities
# --> Authentication request: [Network -> UE] -- Initiate UE authentication (8.2.7)
# --> Authentication response: [UE -> Network] -- deliver authentication response to network (8.2.8)
# --> CS Service Notification: [Network -> UE] -- UE receives a circuit-switched phone call while connected
#                                              -- 8.2.9
# --> Detach Accept (MO): [Network -> UE] -- Network accepts an MO-detach procedure (8.2.10.1)
# --> Detach Accept (MT): [UE -> Network] -- UE accepts an MT-detach procedure (8.2.10.2)
# --> Detach Request (MO): [Network -> UE] -- Network requests an MO-detach procedure (8.2.11.1)
# --> Detach Request (MT): [UE -> Network] -- UE requests an MT-detach procedure (8.2.11.2)
# --> Downlink NAS Transport: [Network -> UE] -- send SMS to UE in encapsulated format (8.2.12)
# --> EMM Information: [Network -> UE] -- send anytime to UE for info about network (8.2.13)
# --> EMM Status: [UE <--> Network] -- send anytime to indicate errors happening (8.2.14)
# --> Extended service request: [UE -> Network] -- UE requests Circuit-switched fallback 
#                                               -- or NAS signaling (8.2.15)
# --> GUTI reallocation: [Network -> UE] -- give the UE a new GUTI (8.2.16)
# --> GUTI reallocation complete: [UE -> Network] -- reallocation OK from UE (8.2.17) 
# --> Identity Request: [Network -> UE] -- ask for a specified identity (8.2.18)
# --> Identity Response: [UE -> Network] -- give the requested identity  (8.2.19)
# --> Security Mode Command: [Network -> UE] -- NAS Signaling security (8.2.20)
# --> Security Mode Complete: [UE -> Network] -- NAS Signaling security OK (8.2.21)
# --> Security Mode Reject: [UE -> Network] -- NAS Signaling security setup failed (8.2.22)
# --> Security Protected NAS Message: [UE <-> Network] -- NAS Security Wrapper (8.2.23)
# --> Service Reject: [Network -> UE] -- Network does not allow UE service access (8.2.24)
# --> Service Request: [UE -> Network] -- NAS Signalling conncetion request (8.2.25)
# --> Tracking Area Update Accept: [Network -> UE] -- provide the UE with EPS MM related data in
#                                                  -- response to a tracking area update request (8.2.26)
# --> Tracking area update complete: [UE -> Network] --If a GUTI has been changed or TMSI changed (8.2.27)
# --> Tracking area update reject: [Network -> UE] -- reject the tracking area updating procedure (8.2.28)
# --> Tracking area update request: [UE -> Network] -- req tracking area update (8.2.29)
# --> Uplink NAS Transport: [UE -> Network] -- sens SMS message to network (8.2.30)
# --> Downlink generic NAS transport: [Network -> UE] -- application message in encapsulation (8.2.31)
# --> Uplink generic NAS transport: [UE -> Network] -- carry an Application layer message (8.2.32)
# --> Control Plane Service Request: [UE -> Network] -- CIoT optimization with UE (8.2.33)
# --> Service Accept: [Network -> UE] -- accept 8.2.33, 8.2.15 or 8.2.25

from time import struct_time

import sys

from LTE.NAS.ESM.handler import handle_nas_esm
# from LTE.NAS.handler import nas_ul_handle
sys.path.insert(0, "./src")
from context.lteue import LTEContext
from config.log_cfg import logger

from pycrate_mobile.TS24301_EMM import (
    EMMAttachComplete, EMMAttachRequest, EMMAuthenticationFailure,
    EMMAuthenticationResponse, EMMDetachAccept, EMMDetachRequestMO,
    EMMStatus, EMMExtServiceRequest, EMMGUTIReallocComplete,
    EMMIdentityResponse, EMMSecurityModeComplete, EMMSecurityModeReject,
    EMMServiceRequest, EMMTrackingAreaUpdateComplete, 
    EMMTrackingAreaUpdateRequest, EMMULNASTransport,
    EMMULGenericNASTransport, EMMCPServiceRequest
)

from pycrate_mobile.TS24301_IE import (IDTYPE_GUTI, IDTYPE_IMEISV, IDTYPE_IMSI)
from pycrate_mobile.TS24008_IE import (IDTYPE_IMEI, IDTYPE_TMSI, IDTYPE_NONE)


def handle_attach_complete(ue: LTEContext, msg: EMMAttachComplete) -> str:
    """Handle Attach Complete message from UE (8.2.2)"""

    # Contains an ESM message only (mandatory)

    # Parse the ESMContainer (at index 1)
    if not msg[1].get_trans():
        sm_type = handle_nas_esm(ue, msg[1])

    return f"EMM-AttachComplete{f'-{sm_type}' if sm_type else ''}"

def handle_attach_request(ue: LTEContext, msg: EMMAttachRequest) -> str:
    """Handle Attach Request message from UE (8.2.4)"""
    
    # Extract KSI and verify it
    ksi = msg["NAS_KSI"]["NAS_KSI"]
    ksi_tsc = ksi["TSC"].get_val()  # Should be 0
    ksi_val = ksi["Value"].get_val()
    
    # Set/verify KSI in context
    ue.nas_context.ksi = ksi_val
    ue.nas_context.tsc = ksi_tsc
    
    # Get and log attach type
    attach_type = msg["EPSAttachType"].get_val()
    logger.debug(f"UE requested attach type: {attach_type}")
    
    # Check mobile identity
    id_type, id_value = msg["EPSID"]["EPSID"].decode()
    logger.debug(f"UE identity type: {id_type}, value: {id_value}")
    
    # Store the identity in UE context based on type
    if id_type == IDTYPE_IMSI:
        if ue.nas_context.imsi.decode('ascii') != id_value:
            raise ValueError(f"IMSI is not expected: got {id_value} exp: {ue.nas_context.imsi}")
    elif id_type == IDTYPE_GUTI:
        if ue.nas_context.guti.decode('ascii') != id_value:
            raise ValueError(f"GUTI is not expected: got {id_value} exp: {ue.nas_context.guti}")


    # Save UE network capabilities
    # Save UE network capabilities
    ue_net_cap = msg["UENetCap"]["UENetCap"].get_val()
    
    # Extract the first 32 bits for security capabilities
    sec_cap = ue_net_cap[:32]  # First 4 bytes (32 bits)
    ue.nas_context.supported_security_algos = sec_cap
    
    # Save the complete network capabilities
    ue.nas_context.ue_network_cap = ue_net_cap
    
    # Must set the algorithm
    ue.nas_context.configure_security_algos()
    ue.derive_lte_nas_keys()

    # Parse the ESMContainer at 5
    if not msg[5].get_trans():
        sm_type = handle_nas_esm(ue, msg[5])

    # logger.debug(f"UE security capabilities (first 32 bits): {sec_cap}")
    # logger.debug(f"UE network capabilities (complete): {ue_net_cap}")
    
    return f"EMM-AttachRequest{f'-{sm_type}' if sm_type else ''}"

def handle_authentication_failure(ue: LTEContext, msg: EMMAuthenticationFailure) -> str:
    """Handle Authentication Failure message from UE (8.2.5)"""

    # Get the AUTS, for synchronization of USIM
    # Type4TLV('AUTS', val={'T':0x30, 'V':14*b'\0'})
    ue.nas_context.auts = msg["AUTS"].get_val()

    cause = msg["EMMCause"].get_val()
    logger.debug(f"Authentication failure cause: {cause}")

    return "EMM-AuthenticationFailure"

def handle_authentication_response(ue: LTEContext, msg: EMMAuthenticationResponse) -> str:
    """Handle Authentication Response message from UE (8.2.8)"""
    
    # Get the RES and check for xRES (no star for LTE)
    res = msg["RES"]["V"].get_val()
    if res != ue.nas_context.xres:
        raise ValueError("Authentication Failed")

    # no eap, no nothing
    return "EMM-AuthenticationResponse"

def handle_detach_accept_mt(ue: LTEContext, msg: EMMDetachAccept) -> str:
    """Handle Detach Accept (MT) message from UE (8.2.10.2)"""

    # No IEs present, information suffices
    return "EMM-DetachAccept"

def handle_detach_request_mo(ue: LTEContext, msg: EMMDetachRequestMO) -> str:
    """Handle Detach Request (MO) message from UE (8.2.11.1)"""

    # Detach Type
    detach_type = msg["EPSDetachType"]["Type"].get_val()
    logger.info(f"MO-Detach. Reason: {detach_type}")

    # KSI check
    ksi = msg["NAS_KSI"]["NAS_KSI"]
    ksi_tsc = ksi["TSC"].get_val()  # Should be 0
    ksi_val = ksi["Value"].get_val()

    if ksi_val != ue.nas_context.ksi and ksi_tsc != 0:
        raise ValueError("Invalid KSI value")

    # The identity should match ideally
    id_type, id = msg["EPSID"].get_val()

    if not check_identity(ue, id_type, id):
        raise ValueError("Identity mismatch!")

    return "EMM-DetachRequest"

def handle_emm_status(ue: LTEContext, msg: EMMStatus) -> str:
    """Handle EMM Status message from UE (8.2.14)"""

    # Informative only
    cause = msg["EMMCause"].get_val()
    logger.debug(f"EMM Status: {cause}")

    return "EMM-Status"

def handle_extended_service_request(ue: LTEContext, msg: EMMExtServiceRequest) -> str:
    """Handle Extended Service Request message from UE (8.2.15)"""
    
    # Get KSI, Service Type, and SID
    ksi = msg["NAS_KSI"]["NAS_KSI"]
    ksi_tsc = ksi["TSC"].get_val()
    ksi_val = ksi["Value"].get_val()

    # Set the KSI
    ue.nas_context.key_set_identifier = ksi_val
    ue.nas_context.tsc = ksi_tsc

    # Get the service type
    service_type = msg["ServiceType"].get_val()
    logger.debug(f"UE requests service type: {service_type}")

    # Can request Circuit switched fallback, or S1 bearer
    return "EMM-ExtServiceRequest"

def handle_guti_reallocation_complete(ue: LTEContext, msg: EMMGUTIReallocComplete) -> str:
    """Handle GUTI Reallocation Complete message from UE (8.2.17)"""
    # Informative
    return "EMM-GUTIReallocComplete"

def handle_identity_response(ue: LTEContext, msg: EMMIdentityResponse) -> str:
    """Handle Identity Response message from UE (8.2.19)"""

    id_type, id = msg["ID"]["ID"].decode()

    if not check_identity(ue, id_type, id):
        raise ValueError("Identity mismatch!")

    return "EMM-IdentityResponse"

def check_identity(ue: LTEContext, id_type: int, id):
    if id_type == IDTYPE_NONE:
        # OK, nothing to do
        return True

    elif id_type == IDTYPE_TMSI:
        if id != ue.nas_context.tmsi:
            logger.critical(f"TMSI mismatch: got {id} exp: {ue.nas_context.tmsi}")
            return False

    elif id_type == IDTYPE_IMSI:
        if id != ue.nas_context.imsi:
            logger.critical(f"IMSI mismatch: got {id} exp: {ue.nas_context.imsi}")
            return False

    elif id_type == IDTYPE_IMEI:
        if id != ue.nas_context.imei:
            logger.critical(f"IMEI mismatch: got {id} exp: {ue.nas_context.imei}")
            return False

    elif id_type == IDTYPE_IMEISV:
        if id != ue.nas_context.imeisv:
            logger.critical(f"IMEISV mismatch: got {id} exp: {ue.nas_context.imeisv}")
            return False
        
    # IMGI is not considered
    return True
    

def handle_security_mode_complete(ue: LTEContext, msg: EMMSecurityModeComplete) -> str:
    """Handle Security Mode Complete message from UE (8.2.21)"""
    
    # Check IMEISV
    if not msg["IMEISV"].get_trans():
        (id_type, imeisv) = msg["IMEISV"]["ID"].decode()

        # Check for match
        if id_type != IDTYPE_IMEISV or imeisv != ue.nas_context.imeisv:
            logger.critical(f"IMEISV mismatch (got: {imeisv}, expected: {ue.nas_context.imeisv})")
            raise ValueError("IMEISV mismatch")

    inner = ""
    # Replayed NASMessage
    if not msg["NASMessage"].get_trans():
        contained_msg = msg[2]

        # XXX WE MUST FIX THIS CIRC
        # inner = nas_ul_handle(ue, contained_msg)

    return inner + "EMM-SecurityModeComplete"

def handle_security_mode_reject(ue: LTEContext, msg: EMMSecurityModeReject) -> str:
    """Handle Security Mode Reject message from UE (8.2.22)"""

    cause = msg["EMMCause"].get_val()
    logger.debug(f"Authentication failure cause: {cause}")

    return "EMM-SecurityModeReject"

def handle_service_request(ue: LTEContext, msg: EMMServiceRequest) -> str:
    """Handle Service Request message from UE (8.2.25)"""

    # We omit mac verification at this point, it is a 
    # short MAC and is handled before

    return "EMM-ServiceRequest"

def handle_tracking_area_update_complete(ue: LTEContext, msg: EMMTrackingAreaUpdateComplete) -> str:
    """Handle Tracking Area Update Complete message from UE (8.2.27)"""
    # No IEs, just informative
    return "EMM-TrackingAreaUpdateComplete"

def handle_tracking_area_update_request(ue: LTEContext, msg: EMMTrackingAreaUpdateRequest) -> str:
    """Handle Tracking Area Update Request message from UE (8.2.29)"""
    
    # Extract EPS update type
    eps_update_type = msg["EPSUpdateType"].get_val()
    logger.debug(f"EPS Update Type: {eps_update_type}")
    
    # Check KSI
    ksi = msg["NAS_KSI"]["NAS_KSI"]
    ksi_tsc = ksi["TSC"].get_val()
    ksi_val = ksi["Value"].get_val()
    
    # Compare security context
    if ksi_tsc != 0 or ksi_val != ue.nas_context.ksi:
        logger.warning(f"KSI mismatch: got {ksi_val}/{ksi_tsc}, expected {ue.nas_context.ksi}/0")
    
    # Check GUTI
    old_guti_type, old_guti = msg["OldGUTI"]["ID"].decode()
    if old_guti_type != IDTYPE_GUTI and ue.nas_context.guti != old_guti:
        raise ValueError(f"Expected GUTI type but got: {old_guti_type}")
    
    # Check and save NonceUE if present
    if not msg["NonceUE"].get_trans():
        nonce_ue = msg["NonceUE"].get_val()
        logger.debug(f"Received NonceUE: {nonce_ue}")
        ue.nas_context.nonce_ue = nonce_ue

    return "EMM-TrackingAreaUpdateComplete"

def handle_uplink_nas_transport(ue: LTEContext, msg: EMMULNASTransport) -> str:
    """Handle Uplink NAS Transport message from UE (8.2.30)"""
    # Handle the SMS (just show it)
    logger.info(msg["NASContainer"])
    return "EMM-ULNASTransport"

def handle_uplink_generic_nas_transport(ue: LTEContext, msg: EMMULGenericNASTransport) -> str:
    """Handle Uplink Generic NAS Transport message from UE (8.2.32)"""
    # The contents are not of use for security ctx
    return "EMM-ULGenericNASTransport"

def handle_control_plane_service_request(ue: LTEContext, msg: EMMCPServiceRequest) -> str:
    """Handle Control Plane Service Request message from UE (8.2.33)"""

    # Extract KSI
    ksi = msg["NAS_KSI"]["NAS_KSI"]
    ksi_tsc = ksi["TSC"].get_val()
    ksi_val = ksi["Value"].get_val()
    
    # Compare security context
    if ksi_tsc != 0 or ksi_val != ue.nas_context.ksi:
        raise ValueError("KSI mismatch")
    
    # Get the service type
    service_type = msg["CPServiceType"].get_val()
    logger.debug(f"UE requests CP service type: {service_type}")
    
    # Process ESMContainer if present (at index 3)
    if not msg[3].get_trans():
        logger.debug(f"ESM Container present!")
        sm_type = handle_nas_esm(ue, msg[3])
    
    # Check for EPS bearer context status
    if not msg["EPSBearerCtxtStat"].get_trans():
        bearer_status = msg["EPSBearerCtxtStat"].get_val()
        logger.debug(f"EPS Bearer Context Status: {bearer_status}")
        
        # Update UE's bearer context status
        ue.bearer_context_status = bearer_status
        
    # Handle device properties if present
    if not msg["DeviceProp"].get_trans():
        device_props = msg["DeviceProp"].get_val()
        logger.debug(f"Device Properties: {device_props}")
    
    return f"EMM-CPServiceRequest{f'-{sm_type}' if sm_type else ''}"
