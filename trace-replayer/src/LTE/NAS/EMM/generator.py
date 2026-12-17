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
from config.log_cfg import logger

import sys

sys.path.insert(0, "./src")

from LTE.NAS.encoder import nas_plain_encode, nas_security_encode
from context.lteue import LTEContext

from pycrate_mobile.TS24301_EMM import (
    EMMAttachAccept,
    EMMAttachReject,
    EMMAuthenticationRequest,
    EMMAuthenticationReject,
    EMMCSServiceNotification,
    EMMDetachAccept,
    EMMDetachRequestMT,
    EMMDLNASTransport,
    EMMInformation,
    EMMDLGenericNASTransport,
    EMMStatus,
    EMMGUTIReallocCommand,
    EMMIdentityRequest,
    EMMSecurityModeCommand,
    EMMServiceAccept,
    EMMServiceReject,
    EMMTrackingAreaUpdateAccept,
    EMMTrackingAreaUpdateReject,
)
from pycrate_mobile.TS24301_IE import (
    PLMN,
    _PTAIList1,
    NAS_KSI,
    EPSID,
    IDTYPE_GUTI,
    IDTYPE_IMSI,
    EPSBearerCtxtStat,
    NASSecAlgo,
    UESecCap,
    PTAIList,
    PagingIdentity,
    EPSDetachTypeMT
)

from pycrate_mobile.TS24008_IE import (
    NetworkName,
    CODTYPE_7B,
    
    IMEISVReq,
    TimeZone,
    TimeZoneTime,
    DLSavingTime,
    GPRSTimer,
)

from pycrate_mobile.TS24011_PPSMS import (
    RP_DATA_MT,
    SMS_DELIVER,
    RPOriginatorAddress
    
)


def gen_nas_emm(ue: LTEContext, msg_type_w_sec: str, payload_container: bytes = None) -> bytes:
    # The last char is the SecHdrType (0-15) (although some of them are redundant)
    msg_type = msg_type_w_sec[:-1]
    sec_hdr = int(msg_type_w_sec[-1])

    # Network -> UE message generators
    if msg_type == "AttachAccept":
        msg = nas_dl_attach_accept(ue, sm_container=payload_container)
    elif msg_type == "AttachReject":
        msg = nas_dl_attach_reject(ue, sm_container=payload_container)
    elif msg_type == "AuthenticationRequest":
        msg = nas_dl_authentication_request(ue)
    elif msg_type == "AuthenticationReject":
        msg = nas_dl_authentication_reject(ue)
    elif msg_type == "CSServiceNotification":
        msg = nas_dl_cs_service_notification(ue)
    elif msg_type == "DetachAccept":
        msg = nas_dl_mo_detach_accept(ue)
    elif msg_type == "DetachRequest":
        msg = nas_dl_mt_detach_request(ue)
    elif msg_type == "DLNASTransport":
        msg = nas_dl_downlink_nas_transport(ue, payload_container)
    elif msg_type == "EMMInformation":
        msg = nas_dl_emm_information(ue)
    elif msg_type == "EMMStatus":
        msg = nas_dl_emm_status(ue)
    elif msg_type == "GUTIReallocation":
        msg = nas_dl_guti_reallocation(ue)
    elif msg_type == "IdentityRequest":
        msg = nas_dl_identity_request(ue)
    elif msg_type == "SecurityModeCommand":
        msg = nas_dl_security_mode_command(ue)
    elif msg_type == "ServiceReject":
        msg = nas_dl_service_reject(ue)
    elif msg_type == "TrackingAreaUpdateAccept":
        msg = nas_dl_tracking_area_update_accept(ue)
    elif msg_type == "TrackingAreaUpdateReject":
        msg = nas_dl_tracking_area_update_reject(ue)
    elif msg_type == "DLGenericNASTransport":
        msg = nas_dl_downlink_generic_nas_transport(ue, payload_container)
    elif msg_type == "ServiceAccept":
        msg = nas_dl_service_accept(ue)
    elif msg_type == "Wrap":
        msg = payload_container
    else:
        raise ValueError(f"Unsupported message type: {msg_type}")

    if sec_hdr > 0 and sec_hdr < 0xF:
        msg = nas_security_encode(ue, msg, sec_hdr)
    elif sec_hdr == 0:
        msg = nas_plain_encode(ue, msg)
    else:
        raise ValueError("Invalid NAS header type")

    # Return the bytes
    return msg

def nas_dl_attach_accept(ue: LTEContext, sm_container: bytes = b'') -> EMMAttachAccept:
    """
    Generate Attach Accept message (8.2.1)
    """
    msg = EMMAttachAccept()
    msg["EPSAttachResult"].set_trans(False)
    msg["EPSAttachResult"].set_val({"V": 1 }) # EPS Only

    # GPRS Timer
    gprs = GPRSTimer()
    gprs["Unit"].set_val(0)
    gprs["Value"].set_val(3)

    msg["T3412"].set_trans(False)
    msg["T3412"].set_val({"V":gprs.to_bytes()})

    # ESM message container
    msg["ESMContainer"].set_trans(False)
    msg["ESMContainer"].set_val({ "V": sm_container })

    # Assign the GUTI to the UE
    msg["GUTI"].set_trans(False)
    id = EPSID()
    id.encode(IDTYPE_GUTI,
        (ue.rrc_context.static.plmn,
        ue.nas_context.mme_group_id,
        ue.nas_context.mme_code,
        ue.nas_context.tmsi))
    msg["GUTI"].set_val({"V": id.to_bytes()})

    return msg

def nas_dl_attach_reject(ue: LTEContext, sm_container: bytes = b'') -> bytes:
    """
    Generate Attach Reject message (8.2.3)
    """
    msg = EMMAttachReject() # 3  : 'Illegal UE'
    msg["EMMCause"].set_val({ "V": 3 })

    # Add container if there
    if sm_container != b'':
        msg["ESMContainer"].set_trans(False)
        msg["ESMContainer"].set_val(sm_container)

    return msg

def nas_dl_authentication_request(ue: LTEContext) -> bytes:
    """
    Generate Authentication Request message (8.2.7)
    """
    msg = EMMAuthenticationRequest()

    # KSI
    ksi = NAS_KSI(
        val={
            "TSC": ue.nas_context.tsc,
            "Value": ue.nas_context.key_set_identifier,
        }
    )
    msg["NAS_KSI"].set_val([ksi.get_val()])

    # RAND
    msg["RAND"].set_trans(False)
    msg["RAND"].set_val({ "V": ue.nas_context.rand})

    # AUTN
    msg["AUTN"].set_trans(False)
    msg["AUTN"].set_val({
        "V":
            [
                (ue.nas_context.autn_seq_xor_ak),
                (ue.nas_context.autn_amf),
                (ue.nas_context.autn_mac),
            ]
    })
    
    return msg

def nas_dl_authentication_reject(ue: LTEContext) -> bytes:
    """
    Generate Authentication Reject message (8.2.6)
    """
    # No fields can be set
    msg = EMMAuthenticationReject()

    return msg

def nas_dl_cs_service_notification(ue: LTEContext) -> bytes:
    """
    Generate CS Service Notification message (8.2.9)
    """
    msg = EMMCSServiceNotification()
    
    paging_ident = PagingIdentity()
    paging_ident["Value"].set_val(1) # IMSI
    msg["PagingIdentity"].set_val({"V": paging_ident.to_bytes()}) 

    # Set CLI (Calling Line Identification)
    msg["CLI"].set_trans(False)
    msg["CLI"].set_val({"V": b'\x60\x04\x01\x03\x03\x07'})

    return msg

def nas_dl_mo_detach_accept(ue: LTEContext) -> bytes:
    """
    Generate Detach Accept (MO) message (8.2.10.1)
    """
    # Done
    msg = EMMDetachAccept()
    return msg

def nas_dl_mt_detach_request(ue: LTEContext) -> bytes:
    """
    Generate Detach Request (MT) message (8.2.11.2)
    """

    msg = EMMDetachRequestMT()

    detachtype = EPSDetachTypeMT()
    detachtype["Type"].set_val(3) # 3 : 'IMSI detach'

    msg["EMMCause"].set_val({"V": detachtype.to_bytes()}) # 3 : 'Illegal UE'

    return msg

def nas_dl_downlink_nas_transport(ue: LTEContext, payload_container: bytes) -> bytes:
    """
    Generate Downlink NAS Transport message (8.2.12)
    """
    
    msg = EMMDLNASTransport()

    # Send a SMS payload - it can be either DATA, ACK or ERROR (CP-)

    # Create an RP-DATA message for Mobile Terminated (MT) SMS
    rp_data = RP_DATA_MT()

    # Set RP-Originator Address (Service Centre address)
    rp_data['RPOriginatorAddress'].set_trans(False)

    rp_originator_address = RPOriginatorAddress()
    rp_originator_address['Ext'].set_val(0)
    rp_originator_address['Type'].set_val(0x01)  # International format
    rp_originator_address['NumberingPlan'].set_val(0x00)  # Unknown
    rp_originator_address['Num'].set_val(b'\x13\x37\x13\x37')  # 1337 service center

    rp_data["RPOriginatorAddress"].set_val({"V": rp_originator_address.to_bytes()})

    # Set RP-Destination Address (usually empty for MT)
    rp_data['RPDestinationAddress'].set_trans(True)
    rp_data['RPDestinationAddress'].set_val({"V": b''})

    # Set RP-User Data (containing TPDU)
    rp_data['RPUserData'].set_trans(False)

    sms_tpdu = SMS_DELIVER()

    # No reply path
    sms_tpdu['TP_RP'].set_trans(False)
    sms_tpdu['TP_RP'].set_val(0)

    # No user data header indicator
    sms_tpdu['TP_UDHI'].set_trans(False)
    sms_tpdu["TP_UDHI"].set_val(0) # No header in UD

    # No status report indicator
    sms_tpdu['TP_SRI'].set_trans(False)
    sms_tpdu['TP_SRI'].set_val(0)

    # No loop prevention
    sms_tpdu['TP_LP'].set_trans(False)
    sms_tpdu['TP_LP'].set_val(0)

    # No more messages to send
    sms_tpdu['TP_MMS'].set_trans(False)
    sms_tpdu['TP_MMS'].set_val(0)

    # Message Type: SMS
    sms_tpdu['TP_MTI'].set_trans(False)
    sms_tpdu['TP_MTI'].set_val(0)

    # TP_OA
    sms_tpdu['TP_OA'].set_trans(False)
    sms_tpdu['TP_OA']['Ext'].set_val(0)
    sms_tpdu['TP_OA']['Type'].set_val(1) # International
    sms_tpdu['TP_OA']['NumberingPlan'].set_val(0) # Unknown
    sms_tpdu['TP_OA']['Num'].set_val(b'\x13\x37\x13\x37') # Unknown

    # TP_PID
    sms_tpdu['TP_PID'].set_trans(False)
    sms_tpdu['TP_PID']['Format'].set_val(1) # Use protocol
    sms_tpdu['TP_PID']['Protocol'].set_val(0) # Unknown


    # TP_DCS
    sms_tpdu['TP_DCS'].set_trans(False)
    sms_tpdu['TP_DCS']['Group'].set_val(0) # general data encoding
    sms_tpdu['TP_DCS']['Charset'].set_val(0) #  7bit encoding

    # Time
    sms_tpdu['TP_SCTS'].set_trans(False)
    sms_tpdu["TP_SCTS"].encode(struct_time((2025, 2, 27, 13, 35, 15, 3, 58, 0)))  # 9 required elements

    # Payload (user data)
    sms_tpdu['TP_UD'].set_trans(False)
    sms_tpdu['TP_UD']["UD"].set_val(b'Hello, BaseJMP')

    # Set RP message
    rp_data['RPUserData'].set_val({ "V": sms_tpdu.to_bytes()})

    # Encode as bytes
    payload_container = rp_data.to_bytes()
    msg["NASContainer"].set_val({ "V": payload_container })

    return msg

def nas_dl_emm_information(ue: LTEContext) -> bytes:
    """
    Generate EMM Information message (8.2.13)
    """
    msg = EMMInformation()

    netfullname = NetworkName()
    netfullname["Name"].set_val(ue.nas_context.network_name_long.encode("ascii"))
    netfullname["Coding"].set_val(CODTYPE_7B)  # 0 = 7 bit encoding (ASCII)
    netfullname["AddCountryInitials"].set_val(1)  # UE sets Country initials

    netshortname = NetworkName()
    netshortname["Name"].set_val(ue.nas_context.network_name_short.encode("ascii"))
    netshortname["Coding"].set_val(CODTYPE_7B)
    netshortname["AddCountryInitials"].set_val(1)

    # Set the full and short name
    msg["NetFullName"].set_trans(False)
    msg["NetShortName"].set_trans(False)
    msg["NetFullName"].set_val({"V": netfullname.to_bytes()})
    msg["NetShortName"].set_val({"V": netshortname.to_bytes()})

    tz = TimeZone()
    tz.encode(+1)
    msg["LocalTimeZone"].set_trans(False)
    msg["LocalTimeZone"].set_val({"V": tz.to_bytes()})

    # Universal Time and Time Zone
    uttz = TimeZoneTime()

    # Get a struct_time object from current time
    # - UnivTimeAndTimeZone: 2024, 11, 28, 08, 14, 06 UTC+0
    curr = struct_time((2025, 2, 27, 13, 35, 15, 3, 58, 0))  # 9 required elements
    uttz.encode(curr)

    msg["UnivTimeAndTimeZone"].set_trans(False)
    msg["UnivTimeAndTimeZone"].set_val({"V": uttz.to_bytes()})

    # Daylight Saving Time
    # - DLSavingTime: 0 ("Sommerzeit")
    dst = DLSavingTime()
    dst["Value"].set_val(0)
    msg["DLSavingTime"].set_trans(False)
    msg["DLSavingTime"].set_val({"V": dst.to_bytes()})
    
    return msg

def nas_dl_emm_status(ue: LTEContext) -> bytes:
    """
    Generate EMM Status message (8.2.14)
    """

    msg = EMMStatus()
    msg["EMMCause"].set_val({ "V": 3 })

    return msg

def nas_dl_guti_reallocation(ue: LTEContext) -> bytes:
    """
    Generate GUTI Reallocation message (8.2.16)
    """
    
    msg = EMMGUTIReallocCommand()

    #if type is IDTYPE_GUTI: ident must be a 4-tuple (PLMN -string of digits-, 
    #        MMEGroupID -uint16-, MMECode -uint8-, MTMSI -uint32-)
    guti = EPSID()
    guti.encode(IDTYPE_GUTI, (
        ue.rrc_context.static.plmn,
        ue.nas_context.mme_group_id,
        ue.nas_context.mme_code,
        ue.nas_context.tmsi))
    
    msg['GUTI'].set_val({"V": guti.to_bytes()})
    
    return msg

def nas_dl_identity_request(ue: LTEContext) -> bytes:
    """
    Generate Identity Request message (8.2.18)
    """
    
    msg = EMMIdentityRequest()
    msg["IDType"].set_val({ "V": IDTYPE_IMSI })

    return msg

def nas_dl_security_mode_command(ue: LTEContext) -> bytes:
    """
    Generate Security Mode Command message (8.2.20)
    """
    
    msg = EMMSecurityModeCommand()
    msg["NASSecAlgo"].set_trans(False)
    
    nsa = NASSecAlgo()
    nsa["CiphAlgo"].set_val(ue.nas_context.selected_security_ciph_algo)
    nsa["IntegAlgo"].set_val(ue.nas_context.selected_security_int_algo)
    
    msg["NASSecAlgo"].set_val({"V": nsa.to_bytes()})

    msg["NAS_KSI"].set_trans(False)
    ksi = NAS_KSI(
        val={
            "TSC": ue.nas_context.tsc,
            "Value":  ue.nas_context.key_set_identifier,
        }
    )
    msg["NAS_KSI"].set_val([ksi.get_val()])
    msg["NAS_KSI"].set_val([ksi.get_val()])

    sec_cap = UESecCap()
    cap_arr = ue.nas_context.supported_security_algos
    sec_cap.set_val(cap_arr)

    msg["UESecCap"].set_trans(False)
    msg["UESecCap"].set_val({"V": sec_cap.to_bytes()})

    # - IMEISVReq: IMEI and Software Version Request
    #     - T: 14
    #     - IMEISVReq:
    #         - Value: 1 (Explicitly request the IMEI and Software Version)
    svreq = IMEISVReq()
    svreq.set_val({"Value": 1})
    msg["IMEISVReq"].set_trans(False)
    msg["IMEISVReq"].set_val({"V": svreq.get_val()})

    # NOTE: NONCE_MME, HASH_MME and REPLAYED_NONCE_UE
    # seem to be very interesint in this command

    # REPLAYED_NONCE_UE
    # The MME may include this information element to indicate 
    # to the UE to use the replayed nonce UE.

    # NONCE_MME
    # The MME may include this information element to indicate 
    # to the UE to use the nonceMME.

    # Hash_MME
    # The MME shall include this information element when the 
    # MME is initiating a SECURITY MODE COMMAND during an attach 
    # or tracking area updating procedure and the ATTACH REQUEST 
    # or TRACKING AREA UPDATE
    
    return msg

def nas_dl_service_reject(ue: LTEContext) -> bytes:
    """
    Generate Service Reject message (8.2.24)
    """
    
    msg = EMMServiceReject()

    # Conditional IE, but we dont include it
    msg["EMMCause"].set_val({"V": 39 }) # Temporarily not available
    
    return msg

def nas_dl_tracking_area_update_accept(ue: LTEContext) -> bytes:
    """
    Generate Tracking Area Update Accept message (8.2.26)
    """

    msg = EMMTrackingAreaUpdateAccept()
    msg["EPSUpdateResult"].set_val({"V": 0})

    return msg

def nas_dl_tracking_area_update_reject(ue: LTEContext) -> bytes:
    """
    Generate Tracking Area Update Reject message (8.2.28)
    """

    msg = EMMTrackingAreaUpdateReject()
    msg["EMMCause"].set_val({"V": 39})

    return msg

def nas_dl_downlink_generic_nas_transport(ue: LTEContext, payload_container: bytes) -> bytes:
    """
    Generate Downlink Generic NAS Transport message (8.2.31)
    """

    msg = EMMDLGenericNASTransport()
    msg["GenericContType"].set_val({"V": 1})
    msg["GenericContainer"].set_val({"V": payload_container}) # Location Services

    return msg

def nas_dl_service_accept(ue: LTEContext) -> bytes:
    """
    Generate Service Accept message (8.2.34)
    """
    msg = EMMServiceAccept()
    msg['EPSBearerCtxtStat'].set_trans(False)

    ctxt = EPSBearerCtxtStat()
    ctxt['EBI_0'].set_val(1)

    msg["EPSBearerCtxtStat"].set_val({"V": ctxt.to_bytes()})

    return msg

if __name__ == "__main__":
    # Testing
    # Create a dictionary to store results
    results = {}
    ue = LTEContext()
    
    # Call each function with None and store the result
    results["attach_accept"] = nas_dl_attach_accept(ue)
    results["attach_reject"] = nas_dl_attach_reject(ue)
    results["authentication_request"] = nas_dl_authentication_request(ue)
    results["authentication_reject"] = nas_dl_authentication_reject(ue)
    results["cs_service_notification"] = nas_dl_cs_service_notification(ue)
    results["mo_detach_accept"] = nas_dl_mo_detach_accept(ue)
    results["mt_detach_request"] = nas_dl_mt_detach_request(ue)
    results["downlink_nas_transport"] = nas_dl_downlink_nas_transport(ue, b'OK')
    results["emm_information"] = nas_dl_emm_information(ue)
    results["emm_status"] = nas_dl_emm_status(ue)
    results["guti_reallocation"] = nas_dl_guti_reallocation(ue)
    results["identity_request"] = nas_dl_identity_request(ue)
    results["security_mode_command"] = nas_dl_security_mode_command(ue)
    results["service_reject"] = nas_dl_service_reject(ue)
    results["tracking_area_update_accept"] = nas_dl_tracking_area_update_accept(ue)
    results["tracking_area_update_reject"] = nas_dl_tracking_area_update_reject(ue)
    results["downlink_generic_nas_transport"] = nas_dl_downlink_generic_nas_transport(ue, b'LKJDFLKDS')
    results["service_accept"] = nas_dl_service_accept(ue)
    
    # Print all results
    for name, result in results.items():
        print(f"\n=== {name} ===")
        print(result.show())