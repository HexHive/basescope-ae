import json
from typing import List, Tuple
from binascii import unhexlify
from scapy.all import rdpcap, UDP, Packet
import os
from pycrate_mobile.NAS5G import parse_NAS5G
from pycrate_asn1dir import RRCNR
from scapy.layers.inet import IP
import logging
from shim.bip_dissector import (
    BIP,
    BIPPDUTransmission,
    msgTypeNames,
    pduTypeNames,
    nrRrcMsgTypeNames,
)
from jsonpath_ng.ext.parser import parse as jp_parse
from pycrate_asn1rt.asnobj import ASN1Obj

# remove old log
if os.path.exists("bip_parsed_payloads.log"):
    os.remove("bip_parsed_payloads.log")

# Setup logging to log parsed payloads to a file
logging.basicConfig(
    filename="bip_parsed_payloads.log",
    format="%(asctime)s - %(message)s",
    level=logging.INFO,
)


def parse_NAS5G_int(pay):
    return parse_NAS5G(pay, inner=True, null_cipher=True)


# Finding the sub PDUs in the RRC message, decoding and modifying them
SUB_PDUS_RRC: List[Tuple[str, ASN1Obj, str]] = [
    # jsonPath, parser, method
    # Recurive descent for the field 'dedicatedNAS-Message'
    ("$..dedicatedNAS-Message", None, parse_NAS5G_int),
    # Recurive descent for the field 'ue-CapabilityRAT-ContainerList' with field 'rat-Type' = 'nr'
    (
        '$..ue-CapabilityRAT-ContainerList[?(@.rat-Type == "nr")].ue-CapabilityRAT-Container',
        RRCNR.NR_RRC_Definitions.UE_NR_Capability,
        "from_uper",
    ),
]


# Define the path to the PCAP file
PCAP_FILE = "./data/bip.pcapng"

# Exclude 4 (Heartbeat) and 5 (Heartbeat ACK)
NON_HEARTBEAT_MSG_TYPES = [6, 7]

# Load PCAP file
packets = rdpcap(PCAP_FILE)


def parse_bip_payload(payload, pdu_type, rrc_msg_type):
    """
    Parses the BIP payload using Pycrate.
    Supports NAS and RRC payload parsing.
    """
    try:
        if pdu_type == 1:  # RRC message
            logging.info(
                f"RRC Message Type: {rrc_msg_type} ({nrRrcMsgTypeNames[rrc_msg_type]})"
            )

            if rrc_msg_type not in range(len(nrRrcMsgTypeNames)):
                raise ValueError(
                    f"Invalid RRC message type '{rrc_msg_type}'. Supported channels are: {nrRrcMsgTypeNames}"
                )

            # NR_RRC_Definitions already imported - parser for each channel
            rrc_pdu = getattr(
                RRCNR.NR_RRC_Definitions,
                f"{nrRrcMsgTypeNames[rrc_msg_type]}-Message".replace("-", "_"),
            )
            rrc_pdu.from_uper(payload)
            decoded = rrc_pdu._to_jval()
            logging.info("JSON Decoded RRC Payload:")
            logging.info(rrc_pdu.to_json())

            # Try to extract the dedicatedNAS-Message field, if present
            _decode_rrc_sub_pdus(decoded)

            # Parse the NAS payload using Pycrate
            return decoded

        elif pdu_type == 2:  # PDU transmission (e.g. IP packet)
            # logging.info("Parsing PDU Transmission")
            # decoded = parse_NAS5G(payload, inner=False, null_cipher=True)
            logging.info(f"Decoded PDU Payload: [DATA]")
            # return decoded
            return None
        else:
            logging.warning(f"Unknown PDU type: {pdu_type}")
            return None
    except Exception as e:
        logging.error(f"Failed to parse payload: {e}")
        return None


def process_bip_packet(packet):
    """
    Processes a single BIP packet, extracting and decoding its payload if applicable.
    """
    # Show all layers for debugging
    # print(packet.show())

    if packet.haslayer(UDP) and (
        packet[UDP].sport == 6897 or packet[UDP].dport == 6897
    ):
        raw_payload = bytes(packet[UDP].payload)  # Get the entire UDP payload
        if raw_payload.startswith(b"\x03\x03"):  # Custom identifier to detect BIP
            bip_layer = BIP(raw_payload)  # Manually force it to be parsed as BIP

            print("Processing BIP packet")
            msg_type = bip_layer.msg_type

            # Filter non-heartbeat messages
            if msg_type in NON_HEARTBEAT_MSG_TYPES:
                logging.info("===============================================")
                logging.info(
                    f"Processing BIP Message Type: {msg_type} ({msgTypeNames.get(msg_type, 'Unknown')})"
                )

                if bip_layer.haslayer(BIPPDUTransmission):
                    pdu_transmission = bip_layer[BIPPDUTransmission]
                    pdu_type = pdu_transmission.pdu_type
                    rrc_msg_type = pdu_transmission.rrc_msg_type
                    payload = bytes(pdu_transmission.payload)

                    print(
                        f"PAYLOAD for {msgTypeNames.get(msg_type, 'Unknown')} {pduTypeNames.get(pdu_type, 'Unknown')} {nrRrcMsgTypeNames.get(rrc_msg_type, 'Unknown')}"
                    )
                    print(payload)
                    input()

                    logging.info(
                        f"PDU Type: {pdu_type} ({pduTypeNames.get(pdu_type, 'Unknown')})"
                    )
                    logging.info(f"Payload Length: {len(payload)} bytes")

                    # Parse the payload using Pycrate
                    parsed_payload = parse_bip_payload(payload, pdu_type, rrc_msg_type)

                    # Plan of action for modifying the payload:

                    # 1: Find valid value ranges for each field
                    # 2: pick a random value for each field
                    # 3: re-encode the payload
                    # 4: re-encode the BIP packet
                    # 5: use scapy to send the packet (only gNB side - ue replies to us with a new packet)
                    # 6: diff the original and modified packet replies
                    # --> c.f. msg_mod.py
                    #  - contains all the steps to modify the NAS payload in an RRC message
                    #  - functions are exported and should be used here

                    if parsed_payload:
                        logging.info(f"Parsed Payload: {parsed_payload}")


def _decode_rrc_sub_pdus(message):
    # search for specific IEs
    for jp, parser, method in SUB_PDUS_RRC:
        # apply jsonPath on jsonObj
        rv = jp_parse(jp).find(message)

        # found at least one element
        if len(rv) > 0:

            # TODO: managed possible multiple elements of rv
            sub_pdu = rv[0].value

            # decode sub_pdu
            res = None

            # if no parser is defined, use the method directly
            if parser is None:
                res_obj, rc = method(unhexlify(sub_pdu))
                if rc == 0:
                    res = res_obj._to_jval()

            else:
                getattr(parser, method)(unhexlify(sub_pdu))
                # retrieve sub_pdu in json format
                res = parser._to_jval()

            # Put the decoded value back in the message
            # Use the jp to update the message
            # Usually only one element in rv
            jp_parse(jp).update(message, res)

            return message

# Process all packets in the PCAP
for packet in packets:
    process_bip_packet(packet)

print("Parsing complete. bip_parsed_payloads.log")
