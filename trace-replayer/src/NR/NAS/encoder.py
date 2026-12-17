from context.nrue import NRContext

from pycrate_mobile.TS24501_FGMM import FGMMSecProtNASMessage
from CryptoMobile.CM import ZUC, SNOW3G, AES_3GPP
from pycrate_core.elt import Element
from config.log_cfg import logger


def nas_security_encode(ue: NRContext, nas_msg: Element, sec_hdr: int = 0):
    # Create the message object and wrap the bytes object
    msg = FGMMSecProtNASMessage()
    nas_msg_pl = nas_msg if isinstance(nas_msg, bytes) else nas_msg.to_bytes()


    # Set the SQN, which is the dl_count for DL
    # Since we encrypt before
    sqn = ue.nas_context.dl_sqn & 0xFF
    msg["Seqn"].set_val(sqn)

    # Set this for consistency
    local_count = ue.nas_context.dl_sqn

    # 1. Encrypt the message
    if sec_hdr == 0 or sec_hdr == 1 or sec_hdr == 3:
        # No encryption, copy the message into the payload
        msg["NASMessage"].set_val(nas_msg_pl)
    elif sec_hdr == 2 or sec_hdr == 4:
        # Encrypt the message, with context
        # and set the payload in the message to be encrypted
        msg["NASMessage"].set_val(nas_msg_pl)
        msg = nas_encrypt(ue, msg, local_count, direction=1)
    else:
        raise ValueError("Invalid security header")

    # 2. Compute the MAC
    if sec_hdr == 0:
        # No integrity, no MAC
        msg["MAC"].set_val(b"\x00" * 4)
    elif sec_hdr > 0 and sec_hdr < 5:
        # Compute the MAC
        msg = nas_compute_integrity(ue, msg, local_count, direction=1)

    # Set the security header
    msg["5GMMHeaderSec"]["SecHdr"].set_val(sec_hdr)
    msg["5GMMHeaderSec"]["EPD"].set_val(0x7E)  # MM

    # Update DL count (SQN) - necessary for a working CounterCheck
    # Only DL used for encoding in DL (AMF -> UE)
    ue.nas_context.dl_sqn += 1

    # Return the encoded message
    return msg.to_bytes(), msg


# This is all we need for the plain encoding
# The default header is already present and set to 0
def nas_plain_encode(ue: NRContext, msg: Element):
    return msg.to_bytes()


# We encode the NAS message, before sending it to the UE
# There is a reference in TS24501_FGMM.py, but we cannot use it flexibly,
# since it does not allow us to control the overflow of the sequence number
def nas_security_decode(
    ue: NRContext, nas_msg: FGMMSecProtNASMessage, direction: int = 0
):
    # Extract the fields from the message
    sec_hdr = nas_msg["5GMMHeaderSec"]["SecHdr"].get_val()
    sqn = nas_msg["Seqn"].get_val()

    # Check the sequence number for inconsistencies
    # (Required for both integrity and ciphering)

    # The message contains *ONLY* the NAS SQN (8 Bit)
    # NAS (DL/UL) COUNT = NAS OVERVLOW (16 Bit) || NAS SQN (8 Bit)
    # Depending on the direction, we have to ues a different
    # `sqn` for UL and DL. (c.f. 6.4.3.1)
    local_count = ue.nas_context.ul_sqn

    # The count for ciphering might need to be adapted
    # (we have to account for overflow)
    # The seqnuence number increases, so it is fine
    if local_count & 0xFF <= sqn:
        local_count = (local_count & ~0xFF) | sqn
    # count wraps around (i.e. 255 -> 0), the overflow is incremented
    else:
        if sqn > 10:
            logger.warning("Warn: The we missed a lot of NAS packets!")

        local_count = ((local_count & ~0xFF) + (1 << 8)) | sqn

    # Update the count in the context
    # It is necessary to do it here, because of
    # possibly nested messages
    if direction == 0:
        ue.nas_context.ul_sqn = local_count

    # Inner decrypted paylopad
    inner = None
    inner_pl = None

    # 1. Check Integrity
    if sec_hdr == 0:
        # NULL integrity, the field is just 4x `0x00`
        pass
    elif sec_hdr > 0 and sec_hdr < 5:
        if not nas_check_integrity(ue, nas_msg, local_count, direction=direction):
            logger.warn("MAC does not match. Going on...")
            # raise ValueError("MAC does not match")
    else:
        raise ValueError(f"Invalid security header: 0x{sec_hdr:02X}")

    # 2. Decrypt the message and get inner payload
    if sec_hdr == 0 or sec_hdr == 1 or sec_hdr == 3:
        # NULL pass, both for integrity and ciphering
        inner_pl = nas_msg["NASMessage"].get_val()
    if sec_hdr == 2 or sec_hdr == 4:
        # We have to decrypt the message, with our context
        inner_pl = nas_decrypt(ue, nas_msg, local_count, direction=direction)

    # Only decrypt
    return inner_pl


# 33.501 6.4.2 (NAS confidentiality mechanisms)
# Returns the inner payload of the NAS message
# Similar to integrity checking, we have to use the same fields
def nas_decrypt(
    ue: NRContext,
    msg: FGMMSecProtNASMessage,
    local_count: int,
    direction: int = 0,
    bearer: int = 0x01,
):
    # Extract the fields from the message
    recv_pl = msg["NASMessage"].get_val()

    # Get fields from context
    algo = ue.nas_context.selected_security_ciph_algo
    k_nas_enc = ue.nas_context.k_nas_enc

    # Finally, decrypt the message (symmetric)
    dec_pl = None

    if algo == 0:
        dec_pl = recv_pl  # Transparent
    elif algo == 1:
        dec_pl = SNOW3G().EEA1(k_nas_enc, local_count, bearer, direction, recv_pl)
    elif algo == 2:
        dec_pl = AES_3GPP().EEA2(k_nas_enc, local_count, bearer, direction, recv_pl)
    elif algo == 3:
        dec_pl = ZUC().EEA3(k_nas_enc, local_count, bearer, direction, recv_pl)
    else:
        raise ValueError("Invalid ciphering algorithm")

    return dec_pl


# We encrypt for Downlink usually
def nas_encrypt(
    ue: NRContext,
    msg: FGMMSecProtNASMessage,
    local_count: int,
    direction: int = 1,
    bearer: int = 0x01,
):
    algo = ue.nas_context.selected_security_ciph_algo
    k_nas_enc = ue.nas_context.k_nas_enc

    # Encrypt the payload (symmetric)
    inner_pl = msg["NASMessage"].get_val()
    enc_pl = None

    if algo == 0:
        enc_pl = inner_pl  # Transparent
    elif algo == 1:
        enc_pl = SNOW3G().EEA1(k_nas_enc, local_count, bearer, direction, inner_pl)
    elif algo == 2:
        enc_pl = AES_3GPP().EEA2(k_nas_enc, local_count, bearer, direction, inner_pl)
    elif algo == 3:
        enc_pl = ZUC().EEA3(k_nas_enc, local_count, bearer, direction, inner_pl)
    else:
        raise ValueError("Invalid ciphering algorithm")

    # Set the encrypted payload
    msg["NASMessage"].set_val(enc_pl)

    # TODO: is this necessary?
    return msg


# 33.501 6.4.3 (NAS integrity mechanisms)
# direction: 0 = UL; 1 = DL
#
# Supported algorithms (all except NULL):
# NIA0 - NULL (only allowed for emergency services)
# NIA1 - SNOW3G
# NIA2 - AES
# NIA3 - ZUC
def nas_check_integrity(
    ue: NRContext,
    nas_msg: FGMMSecProtNASMessage,
    local_count: int,
    direction: int = 0,
    bearer: int = 0x01,
):

    # Extract the MAC from the message (reference)
    recv_mac = nas_msg["MAC"].get_val()

    # Get the parameters for integrity protection
    algo = ue.nas_context.selected_security_int_algo
    # We can only check integrity *after* the SMC and the AuthReq
    k_nas_int = ue.nas_context.k_nas_int

    # 6.4.3.1: The BEARER input shall be equal to the NAS connection identifier.
    # Default bearer ID for 3GPP is 0x01 and for non-3GPP is 0x02 (though 5 bits reserved)
    # The reason why this is constant is that there is at most one NAS connection, per UE

    # Protected Message: SEQN || NAS Message
    # c.f. Annex D.3 (COUNT || MESSAGE || DIRECTION || BEARER)
    prot_msg = nas_msg["Seqn"].to_bytes() + nas_msg["NASMessage"].get_val()

    # SNOW3G, returns 4 byte MAC
    if algo == 0:
        return True  # No integrity, no MAC verification
    elif algo == 1:
        res_mac = SNOW3G().EIA1(k_nas_int, local_count, bearer, direction, prot_msg)
    # AES, returns 4 byte MAC
    elif algo == 2:
        res_mac = AES_3GPP().EIA2(k_nas_int, local_count, bearer, direction, prot_msg)
    # ZUC, returns 4 byte MAC
    elif algo == 3:
        res_mac = ZUC().EIA3(k_nas_int, local_count, bearer, direction, prot_msg)
    else:
        raise ValueError("Invalid integrity algorithm")

    if res_mac != recv_mac:
        logger.debug(f"MAC Verification failed: exp: {res_mac}, recv: {recv_mac}")

        if ue.nas_context.allow_zero and recv_mac == b"\x00" * 4:
            logger.warning("MAC is zero, but we expect a real MAC! Go ahead..")
            return True

    # Compare the calculated MAC with the one from the message
    return res_mac == recv_mac


# Compute usually for DL, so direction = 1 by default
# Returns the modified FGMMSecProtNASMessage where Seqn and MAC are set
def nas_compute_integrity(
    ue: NRContext,
    msg: FGMMSecProtNASMessage,
    local_count: int,
    direction: int = 1,
    bearer: int = 0x01,
):
    # Get the parameters for integrity protection
    algo = ue.nas_context.selected_security_int_algo
    k_nas_int = ue.nas_context.k_nas_int

    # Compute the mac, using the provided counter
    comp_mac = None
    # Protected Message: SEQN || NAS Message
    # c.f. Annex D.3 (COUNT || MESSAGE || DIRECTION || BEARER)
    buf = msg["Seqn"].to_bytes() + msg["NASMessage"].get_val()

    if algo == 0:
        comp_mac = b"\x00" * 4  # No integrity, no MAC
    elif algo == 1:
        comp_mac = SNOW3G().EIA1(k_nas_int, local_count, bearer, direction, buf)
    elif algo == 2:
        comp_mac = AES_3GPP().EIA2(k_nas_int, local_count, bearer, direction, buf)
    elif algo == 3:
        comp_mac = ZUC().EIA3(k_nas_int, local_count, bearer, direction, buf)
    else:
        raise ValueError("Invalid integrity algorithm")

    # Set the MAC in the message
    msg["MAC"].set_val(comp_mac)

    # TODO: is this necessary?
    return msg
