"""
==== Base Jmp Mini Core ====

- This uses scapy and pycrate to process BIP packets
- We try to communicate with the BIP implementation on the UE and do proper communication
- Ideally, the BIP stuff should be transparent, so that we can directly apply this to *all* implementations

- There will be two modes:
    1. Offline mode: We read a pcap file and process the packets that are uplink only
        - The implementation just prints what it would send to the UE, but does not actually send it
        - Since it is a recording, this is the "sandbox" mode, where we can see what the core/gNB would send to the UE, and debug
    2. Online mode: We use scapy and do communicate live with the UE that runs
        - This shows what actually happens on the UE
"""

from scapy.all import rdpcap, Packet, PacketList, UDP
from shim.bip_dissector import BIP, rrcMsgTypeNames

from context.nrue import NRContext

from NR.RRC.handler import handle_ul_rrc

# Mode selection
MODE = "offline"  # or: "online"

# BIP specifics
PCAP_FILE = "./data/encrypted-aes-traffic.pcapng"
BIP_PAYLOAD_TYPES = [6, 7]
BIP_UDP_PORT = 6897


def process_bip_packet(packet: Packet):
    # Filter out non-BIP packets
    if not packet.haslayer("UDP"):
        return
    if not (packet[UDP].dport == BIP_UDP_PORT or packet[UDP].sport == BIP_UDP_PORT):
        return

    # Parse the BIP packet with our dissector
    bip_packet = BIP(bytes(packet[UDP].payload))

    # Filter non-heartbeat messages, that have a payload
    if bip_packet.msg_type not in BIP_PAYLOAD_TYPES:
        return
    if not bip_packet.haslayer("BIPPDUTransmission"):
        return
    # Filter RRC messages
    if not bip_packet.pdu_type == 1:
        return

    pdu_transmission = bip_packet["BIPPDUTransmission"]
    rrc_msg_type = pdu_transmission.rrc_msg_type
    payload = bytes(pdu_transmission.payload)

    # We only want UL messages
    if rrc_msg_type not in [5, 6, 7]:
        return

    print(f"RRC: {rrcMsgTypeNames[rrc_msg_type]}")

    # Now use RRC handlers :)
    handle_ul_rrc(UE_CTX, payload, rrc_msg_type)

    input("Next...")


def offline_mode():
    # Get the packets from the PCAP file
    packets: PacketList = rdpcap(PCAP_FILE)

    for packet in packets:
        process_bip_packet(packet)


def online_mode():
    pass


if __name__ == "__main__":

    # UE context
    UE_CTX = NRContext(
        opc="64097b52589f63f12eec5172b49929d9",
        ki="00000000000000000000000064617665",
        rand="0165b06e1d2965b74f09f2c2e80dca43",
        autn_seq_xor_ak="595f95c479c1",
        autn_amf="8000",
        autn_mac="911a96c2434aecda",
        abba="0000",
        preferred_int_algo=0x02,
        preferred_ciph_algo=0x02,
        amf_set_id=0xAA,
        amf_pointer_id=0x3F,
        amf_region_id=0xAA,
        imei="353490069873319",
        imeisv="4370816125816151",
        supi="001011234567895",
        mcc="001",
        mnc="01",
        tac=0x0001,
        cell_id="00000001",
        req_rinmr=True,
        tmsi=0xABCD,
    )

    # Debug output
    UE_CTX.show_cryptographic_context()

    if MODE == "offline":
        offline_mode()
    elif MODE == "online":
        online_mode()
    else:
        raise ValueError("Invalid mode selected")
