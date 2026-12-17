from NR.NAS.handler import nas_ul_handle
from NR.NAS.encoder import nas_security_decode
from context.nrue import *
from config.log_cfg import logger
from pycrate_asn1rt.utils import *

from pycrate_mobile.TS24501_FGMM import FGMMTypeClasses, FGMMSecProtNASMessage
from pycrate_mobile.TS24501_FGSM import FGSMTypeClasses


def nas_sdu(ue: NRContext, nas_pl: bytes, direction=0):
    # Parse and decrypt the NAS payload
    try:
        msg = nas_parse_and_decrypt(ue, nas_pl, direction)

        # Handle the message
        if direction == 0:
            return nas_ul_handle(ue, msg)

    except Exception as e:
        logger.error(f"Could not parse NAS SDU: {e}")
        # import traceback
        # logger.error(f"Traceback: \n{traceback.format_exc()}")

        return "INVAL", None


# An overview of the NAS message types: https://www.sqimway.com/nr_nas.php
# Reference for all the message types and their IEs: TS 24.501 Page 760 ff
def nas_parse_and_decrypt(ue: NRContext, nas_pl: bytes, direction=0):

    # Sanity check
    if len(nas_pl) < 3:
        raise ValueError("NAS payload is too short")

    # First byte is Extended Protocol Discriminator (EPD) (5GMM 0x7e or 5GSM 0x2e)
    # Second Byte is Security Header Type (0x00-0x04)
    epd = nas_pl[0]
    sec_hdr = nas_pl[1]
    type_or_mac = nas_pl[2]

    # Cases:
    # Third Byte is the Message Type (0x00-0xff), if the Security Header Type is 0x00
    # Third Byte is MAC-I (4 Bytes), if the Security Header Type is at least 0x01

    # Message container
    msg = None

    # 5GMM
    if epd == 0x7E:

        # No security, we have the message type
        # And we know that it is a plain message
        if sec_hdr == 0:
            msg_type = type_or_mac

            # Get a class instance and parse the message
            # If message Type: 65-109 -> Mobility Management
            if msg_type >= 65 and msg_type <= 109:
                msg = FGMMTypeClasses[msg_type]()
                try:
                    msg.from_bytes(nas_pl)
                except Exception as e:
                    raise ValueError("Error parsing plain NAS message")
            else:
                raise ValueError("Message Type does not exist")

        # Security, we have the MAC-I
        # So we know that it is a protected message
        elif sec_hdr > 0 and sec_hdr < 5:
            msg = FGMMSecProtNASMessage()
            msg.from_bytes(nas_pl)

    # 5GSM
    elif epd == 0x2E:

        # The 5GSM message can only be contained in a container,
        # where the container was already encrypted. I.e. we don't
        # have to decrypt the message, but only parse it. (omit sec_hdr)
        # Message type is right behind the EPD,SecHdr,MsgType
        if len(nas_pl) < 4:
            raise ValueError("NAS payload is too short for 5GSM")

        # Must have at least 4 bytes
        msg_type = nas_pl[3]

        # If message Type: 193-219 -> Session Management
        if msg_type >= 193 and msg_type <= 219:
            msg = FGSMTypeClasses[msg_type]()
            msg.from_bytes(nas_pl)

    else:
        raise ValueError("EPD Type does not exist")

    # Check the type and dispatch to handlers (either NAS_security or MM/SM)
    # Since multiple messages can be contained, we must handle them in some order
    # Here, we first do the NASContainer, and then the PayloadContainer for
    # cleartext messages

    # Only RegistrationRequest (65), ServiceRequest (76),
    # ControlPlaneServiceRequest (79), and SecurityModeComplete (94)
    # Contain 'NASContainer', for nested NAS messages
    if epd == 0x7E and sec_hdr == 0 and msg_type in (65, 76, 79, 94):
        nas_cont_payl = msg["NASContainer"]

        # Check, if it is in the message (since it is optional)
        # We parse and replace
        if not nas_cont_payl.get_trans():
            try:
                inner_cont = nas_parse_and_decrypt(
                    ue, nas_cont_payl["V"].get_val(), direction
                )
                msg.replace(nas_cont_payl, inner_cont)
            except Exception as e:

                # OAI sometimes puts empty containers here, so lets
                # just go on if the packet is invalid
                msg["NASContainer"].set_trans(True)
                

    # RegistrationRequest (65), ControlPlaneServiceRequest (79), ULNAS (103) and DLNAS (104)
    # contain a Payload Container, which is NOT necessarily a NAS message
    # It can be 5GSM, SMS, UEPOL, .... but not 5GMM
    if epd == 0x7E and sec_hdr == 0 and msg_type in (65, 79, 103, 104):
        payl_cont_type = msg["PayloadContainerType"]
        payl_cont = msg["PayloadContainer"]

        # Check, if it is in the message (since it is optional)
        if not payl_cont_type.get_trans() and not payl_cont.get_trans():
            cont_type = payl_cont_type["V"].get_val()
            cont = payl_cont["V"].get_val()
            payl = parse_container(ue, cont_type, cont, direction)
            msg.replace(payl_cont, payl)

    # If the message is encrypted or protected, we want to decrypt it
    # and replace the payload with the decrypted and parsed message
    if epd == 0x7E and sec_hdr > 0:
        inner_pl = nas_security_decode(ue, msg, direction)
        inner = nas_parse_and_decrypt(ue, inner_pl, direction)
        msg.replace(msg["NASMessage"], inner)

    # 5GSM and we have a PortMgmtInfoContainer (nested message)
    # TODO: Read into the spec (24.519) about this
    if epd == 0x2E and msg_type in (193, 201, 203, 204):
        ether_cont = msg["PortMgmtInfoContainer"]
        if not ether_cont.get_trans():
            raise NotImplementedError("PortMgmtInfoContainer not supported")

    # The message is decrypted, and recursively parsed
    return msg


# For now, we only support N1SM (Session Management)
# no sms, lpp, sor, uepol, ....
def parse_container(ue: NRContext, cont_type: int, cont: bytes, direction: int):
    # The type must be 0x01 (N1SM) -> 5GSM message
    if cont_type == 0x01:
        # A SM message is parsed with our nas_parse function
        return nas_parse_and_decrypt(ue, cont, direction)

    if cont_type < 0x10:
        raise NotImplementedError(f"Container Type {cont_type} not supported")

    raise ValueError(f"Container Type {cont_type} does not exist (max 0x0f)")
