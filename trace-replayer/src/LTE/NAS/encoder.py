
from context.lteue import LTEContext
from pycrate_mobile.NASLTE import parse_NASLTE_MT
from pycrate_core.elt import Element
from pycrate_mobile.TS24301_EMM import EMMSecProtNASMessage
from CryptoMobile.CM import ZUC, SNOW3G, AES_3GPP

from config.log_cfg import logger

# Handling of LTE messages is mostly similar to 5G 
# since the same algorithms are used
# However, field names differ and must be handled differently.

def nas_security_encode(ue: LTEContext, nas_msg: Element, sec_hdr: int) -> bytes:
    """
    Encode a NAS message with security protection
    """

    msg = EMMSecProtNASMessage()
    nas_msg_pl = nas_msg if isinstance(nas_msg, bytes) else nas_msg.to_bytes()

    # Set SQN (lower 8 bits)
    sqn = ue.nas_context.dl_sqn & 0xFF
    msg["Seqn"].set_val(sqn)

    # Consistency
    local_count = ue.nas_context.dl_sqn
    
    # Set the payload for possible encryption
    msg["NASMessage"].set_val(nas_msg_pl)

    # 1) Encrypt message
    if sec_hdr == 1 or sec_hdr == 3 or sec_hdr >= 0xc:
        pass # no encryption applied
    elif sec_hdr == 2 or sec_hdr == 4:
        msg = nas_encrypt(ue, msg, local_count, direction=1)
    else:
        raise Exception("Invalid security header")
    
    # 2) MAC on top
    if sec_hdr > 0:
        msg = nas_compute_integrity(ue, msg, local_count, direction=1)
    else: 
        msg["MAC"].set_val(b'\x00' * 4)

    msg["EMMHeaderSec"]["SecHdr"].set_val(sec_hdr)
    msg["EMMHeaderSec"]["ProtDisc"].set_val(7) # EMM

    # Increment SQN
    ue.nas_context.dl_sqn += 1

    return msg.to_bytes()

def nas_encrypt(
    ue: LTEContext,
    msg: EMMSecProtNASMessage,
    local_count: int,
    direction: int = 1,
    bearer: int = 0x00
):
    algo = ue.nas_context.selected_security_ciph_algo
    k_nas_enc = ue.nas_context.k_nas_enc

    # Encrypt the payload (symmetric)
    inner_pl = msg["NASMessage"].get_val()
    enc_pl = None

    if algo == 0:
        enc_pl = inner_pl
    elif algo == 1:
        enc_pl = SNOW3G().EEA1(k_nas_enc, local_count, bearer, direction, inner_pl)
    elif algo == 2:
        enc_pl = AES_3GPP().EEA2(k_nas_enc, local_count, bearer, direction, inner_pl)
    elif algo == 3:
        enc_pl = ZUC().EEA3(k_nas_enc, local_count, bearer, direction, inner_pl)
    else:
        raise ValueError("Invalid ciphering algorithm")
        
    msg["NASMessage"].set_val(enc_pl)

    return msg

def nas_compute_integrity(
    ue: LTEContext,
    msg: EMMSecProtNASMessage,
    local_count: int,
    direction: int = 1,
    bearer: int = 0x00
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

    return msg

# This is all we need for the plain encoding
# The default header is already present and set to 0
def nas_plain_encode(ue: LTEContext, msg: Element):
    return msg.to_bytes()


def nas_security_decode(ue: LTEContext, nas_msg: EMMSecProtNASMessage, direction: int = 0):
    sec_hdr = nas_msg["EMMHeaderSec"]["SecHdr"].get_val()
    sqn = nas_msg["Seqn"].get_val()


    # Local count and received count are compared
    local_count = ue.nas_context.ul_sqn

    # Get the count for integrity + encryption
    if local_count & 0xFF <= sqn:
        local_count = (local_count & ~0xFF) | sqn
    # count wraps around (i.e. 255 -> 0), the overflow is incremented
    else:
        if sqn > 10:
            logger.warning("Warn: The we missed a lot of NAS packets!")
    
        # Update local count for wraparound
        local_count = ((local_count & ~0xFF) + (1 << 8)) | sqn
    
    if direction == 0:
        ue.nas_context.ul_sqn = local_count

    # 1) Integrity
    if sec_hdr > 0:
        if not nas_check_integrity(ue, nas_msg, local_count, direction=direction):
            raise ValueError("MAC  mismatch")

    # 2) Decryption

    # Transparent (though 5 is not 100% true)
    if sec_hdr in [0, 1, 3, 5]:
        inner_pl = nas_msg["NASMessage"].get_val()
    elif sec_hdr in [2, 4]:
        inner_pl = nas_decrypt(ue, nas_msg, local_count, direction=direction)
        

    return inner_pl

def nas_decrypt(
    ue: LTEContext,
    msg: EMMSecProtNASMessage,
    local_count: int,
    direction: int = 0,
    bearer: int = 0x00,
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

def nas_check_integrity(ue: LTEContext,
    nas_msg: EMMSecProtNASMessage,
    local_count: int,
    direction: int = 0,
    bearer: int = 0x00,
):
    recv_mac = nas_msg["MAC"].get_val()

    algo = ue.nas_context.selected_security_int_algo

    # We can only check integrity *after* the SMC and the AuthReq
    k_nas_int = ue.nas_context.k_nas_int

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
