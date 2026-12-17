import logging
from binascii import unhexlify, hexlify
from pycrate_asn1dir import RRCNR
from pycrate_mobile.NAS5G import parse_NAS5G

# Setup logging
logging.basicConfig(level=logging.INFO)


def decode_rrc_asn1(rrc_hex):
    """Decode the RRC ASN.1 packet"""
    rrc_message = RRCNR.NR_RRC_Definitions.DL_CCCH_Message
    rrc_message.from_uper(rrc_hex)
    logging.info(f"JER Decoded RRC: {rrc_message.to_json()}")
    return rrc_message


def extract_nas_payload_from_rrc(rrc_message):
    """Extract the NAS payload from the RRC ASN.1 message"""
    try:
        nas_payload_hex = rrc_message["message"][1][1]["criticalExtensions"][1][
            "dedicatedNAS-Message"
        ]
        print(nas_payload_hex)
        input()
        logging.info(f"Extracted NAS Payload (Hex): {nas_payload_hex}")
        return nas_payload_hex
    except KeyError as e:
        raise ValueError(
            "Could not find the dedicatedNAS-Message field in the RRC message."
        ) from e


def decode_nas_asn1(nas_payload_hex):
    """Decode the NAS ASN.1 packet"""
    nas_message = parse_NAS5G(nas_payload_hex, inner=True, null_cipher=True)
    logging.info(f"Decoded NAS: {nas_message[0]._to_jval()}")
    return nas_message[0]


def modify_nas_fields(nas_message, modifications):
    """Modify specific fields in the NAS message, ensuring validity using set_val()"""
    for field_path, new_value in modifications:
        current_obj = nas_message
        try:

            for field in field_path:
                current_obj = current_obj[field]
            to_mod = current_obj
            print(to_mod)
            input()
            to_mod.set_val(new_value)
            logging.info(f"Updated NAS field {field_path} to {new_value}")

        except Exception as e:
            logging.error(f"Failed to modify NAS field '{field_path}': {e}")
            raise e


def reencode_nas_asn1(nas_message):
    """Re-encode the NAS message back to an octet string (ASN.1)"""
    encoded_nas = nas_message.to_bytes()
    logging.info(f"Re-encoded NAS Payload (Hex): {encoded_nas}")
    return encoded_nas


def replace_nas_in_rrc(rrc_message, new_nas_hex):
    """Replace the NAS payload in the RRC message"""
    try:
        rrc_message["message"][1][1]["criticalExtensions"][1][
            "dedicatedNAS-Message"
        ] = new_nas_hex
        logging.info(f"Replaced NAS payload in RRC message.")
    except KeyError as e:
        raise ValueError(
            "Could not update the dedicatedNAS-Message field in the RRC message."
        ) from e


def reencode_rrc_asn1(rrc_message):
    """Re-encode the RRC message back to an ASN.1 packet"""
    encoded_rrc = rrc_message.to_uper()
    encoded_rrc_hex = hexlify(encoded_rrc).decode("utf-8")
    logging.info(f"Re-encoded RRC (Hex): {encoded_rrc_hex}")
    return encoded_rrc_hex


def main():
    # Example input RRC hex message (ASN.1-encoded RRC with NAS)
    rrc_hex = b"0\000\b\000\000"

    # 1. Decode the RRC ASN.1
    rrc_message = decode_rrc_asn1(rrc_hex)
    val = rrc_message()

    print(f"Decoded RRC: {val}")

    # 2. Extract the NAS payload from the RRC
    nas_payload_hex = extract_nas_payload_from_rrc(val)

    # 3. Decode the NAS ASN.1
    nas_message = decode_nas_asn1(nas_payload_hex)

    # 4. Modify specific NAS fields (currently hardcoded for demonstration)
    modifications = [
        (["5GMMHeader", "SecHdr"], 1),  # Change Security Header Type
        (["NAS_KSI", "NAS_KSI", "TSC"], 1),  # Change TSC (Transaction Sec Cnt)
    ]
    modify_nas_fields(nas_message, modifications)

    # 5. Re-encode the modified NAS ASN.1
    new_nas_hex = reencode_nas_asn1(nas_message)

    # 6. Replace the modified NAS back into the RRC message
    replace_nas_in_rrc(val, new_nas_hex)

    # 7. Re-encode the RRC ASN.1 with the new NAS payload
    new_rrc_hex = reencode_rrc_asn1(rrc_message)

    print(f"Pre-Modified RRC (Hex):     {hexlify(rrc_hex).decode('utf-8')}")
    print(f"Final Re-encoded RRC (Hex): {new_rrc_hex}")

    # Sanity Check: Re-Parse the modified NAS message
    new_rrc_message = decode_rrc_asn1(unhexlify(new_rrc_hex))
    new_nas_payload_hex = extract_nas_payload_from_rrc(new_rrc_message())
    _ = decode_nas_asn1(new_nas_payload_hex)


if __name__ == "__main__":
    main()
