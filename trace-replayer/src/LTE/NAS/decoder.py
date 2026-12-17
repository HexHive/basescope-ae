from context.lteue import LTEContext
from config.log_cfg import logger

from pycrate_asn1rt.utils import *

from pycrate_mobile.NASLTE import parse_NASLTE_MO
from pycrate_mobile.TS24301_EMM import EMMSecProtNASMessage, EMMTypeMOClasses, ESMTypeClasses
from pycrate_mobile.TS24011_PPSMS import PPSMSCPTypeClasses

from LTE.NAS.handler import nas_ul_handle
from LTE.NAS.encoder import nas_security_decode


def nas_sdu(ue: LTEContext, nas_pl: bytes) -> str:
    # Parse & decrypt
    try:
        msg = nas_parse_and_decrypt(ue, nas_pl)

        # Handle it
        return nas_ul_handle(ue, msg)

    except Exception as e:
        logger.error(f"Could not parse NAS SDU: {e}")
        return "INVAL"

# LTE NAS message handling is specified in TS 24.301
def nas_parse_and_decrypt(ue: LTEContext, nas_pl: bytes):
    # Sanity check
    if len(nas_pl) < 3:
        raise ValueError("NAS payload too short")

    # Protocol Discriminator is the lower part of the first octet
    pd = nas_pl[0] & 0x0F
    
    # Depending on the pd either: bearer || sec_hdr
    bearer_or_sec_hdr = (nas_pl[0] & 0xF0) >> 4
    msg = None

    # EMM message type 
    if pd == 0x7:
        # We know: it is a sec_hdr
        sec_hdr = bearer_or_sec_hdr
        message_type = nas_pl[1]

        # And the next octet is a message type or MAC
        # depending on the sec_hdr ( ==> 0 is ok)
        
        if sec_hdr == 0:
            if message_type >= 65 and message_type <= 105:
                msg = EMMTypeMOClasses[message_type]()
                try:
                    msg.from_bytes(nas_pl)
                except Exception as e:
                    raise ValueError(f"Error parsing plain NAS: {e}")
            else:
                raise ValueError("Message Type does not exist")
        else:
            # It is actually a MAC protected message, so we know
            msg = EMMSecProtNASMessage()
            msg.from_bytes(nas_pl)
    
    # ESM message type
    elif pd == 0x2:
        
        # At least oct1, PTI and Type
        if len(nas_pl) < 3:
            raise ValueError("ESM message too short")
        
        # procedure transaction identity is next octet
        # but we parse it and figure it out by ourselves

        # then message type
        message_type = nas_pl[2]

        # Now get the message type
        if message_type >= 193 and message_type <= 235:
            msg = ESMTypeClasses[message_type]()
            msg.from_bytes(nas_pl)

    else:
        raise ValueError("PD Type not handled")

    # Check the type and dispatch to handlers:
    # - either NAS_security if sec_hdr > 0 (recursion)
    # - or MM if sec_hdr == 0 and type is 0x7 (recursion)
    # - or SM if type is 0x2 (bot)

    if pd == 0x7 and sec_hdr == 0:

        # message types containing an 
        # optional inner ESMContainer:
        #
        # AttachRequest (65)
        # AttachAccept (66)
        # AttachComplete (67)
        # AttachReject (68)
        # CP Service Request (77)
        
        if message_type in [65,66,67, 68, 77]:
            nas_cont_payl = msg["ESMContainer"]
            if not nas_cont_payl.get_trans():
                # Now parse it actually
                inner_cont = nas_parse_and_decrypt(
                    ue, nas_cont_payl["V"].get_val()
                )
                # Put in the new one
                msg.replace(nas_cont_payl, inner_cont)

        # message types containing an optional
        # inner NAS Container (SMS thing)
        #
        # CP Service Request (77)
        # DLNASTransport (98) (obviously)

        if message_type in [77, 98]:
            nas_cont_payl   = msg['NASContainer']
            if not nas_cont_payl.get_trans():
                ppsms_payl = nas_cont_payl["V"].get_val()

                inner_pd = ppsms_payl[0] & 0xF
                inner_type = ppsms_payl[1]
            
                # Now it must be 0x9 (PP-SMS)
                # Also the type must be one of DATA, ACK, ERROR
                if inner_pd == 9 and inner_type in [1,4,16]:
                    sms_cont = PPSMSCPTypeClasses[inner_type]()
                    try:
                        sms_cont.from_bytes(ppsms_payl)
                    except Exception as e:
                        # Well, we just skip this one, and treat it
                        # as a buffer that is not parsed.
                        return msg

                    # Success TODO: is this really correct? break here
                    msg.replace(ppsms_payl, sms_cont)

        # One extra case: NASMessage in SMComplete (94)
        if message_type in [94]:
            nas_cont_payl = msg["NASMessage"]
            if not nas_cont_payl.get_trans():
                inner_nas = nas_parse_and_decrypt(
                    ue, nas_cont_payl["V"].get_val()
                )

                # Replace the container
                msg.replace(nas_cont_payl, inner_nas)

    # Decrypt if sec_hdr > 0
    if pd == 0x7 and sec_hdr > 0:
        inner_pl = nas_security_decode(ue, msg)
        inner = nas_parse_and_decrypt(ue, inner_pl)
        msg.replace(msg["NASMessage"], inner)

    # No port mgmt info in LTE, so no extra parsing required
    
    return msg