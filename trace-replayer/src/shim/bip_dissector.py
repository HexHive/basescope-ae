# Inspired by RLS lua dissector
# https://github.com/aligungr/UERANSIM/blob/master/tools/rls-wireshark-dissector.lua

from typing import Type
from scapy.all import Packet, IP, UDP, IPv6, bind_layers, Raw
from scapy.fields import (
    ByteField,
    IntField,
    PacketListField,
    ConditionalField,
)


# Mapping for message types, PDU types, and RRC message types
msgTypeNames = {
    0: "[Reserved]",
    1: "[Reserved]",
    2: "[Reserved]",
    3: "[Reserved]",
    4: "Out-of-band Notification",
    5: "Out-of-band Modification",
    6: "PDU Transmission",
    7: "PDU Transmission ACK",
}

pduTypeNames = {
    0: "LTE_RRC",
    1: "NR_RRC",
    2: "Data",
}

nrRrcMsgTypeNames = {
    0: "BCCH-BCH",
    1: "BCCH-DL-SCH",
    2: "DL-CCCH",
    3: "DL-DCCH",
    4: "PCCH",
    5: "UL-CCCH",
    6: "UL-CCCH1",
    7: "UL-DCCH",
}

lteRrcMsgTypeNames = {
    0: "BCCH-BCH",
    1: "BCCH-DL-SCH",
    2: "MCCH",
    3: "PCCH",
    4: "DL_CCCH",
    5: "DL-DCCH",
    6: "UL_CCCH",
    7: "UL_DCCH",
}

class BIP(Packet):
    name = "BaseJMP Introspection Protocol"
    fields_desc = [
        ByteField("start", 0x09),  # First byte always 0x09 # 1B
        ByteField("version_major", 0),  # 1B
        ByteField("version_minor", 0),  # 1B
        ByteField("version_patch", 0),  # 1B
        ByteField("msg_type", 0),  # MsgType # 1B
        IntField("instance", 0),
        IntField("msg_counter", 0),
    ]

    def guess_payload_class(self, payload):
        msg_type = self.msg_type
        if msg_type == 4:
            return BIPOutOfBandNotification
        elif msg_type == 5:
            return BIPOutOfBandModification
        elif msg_type == 6:
            return BIPPDUTransmission
        elif msg_type == 7:
            return BIPPDUTransmissionACK
        return Packet.guess_payload_class(self, payload)


class BIPOutOfBandNotification(Packet):
    name = "Out-of-Band Notification"
    fields_desc = [
        IntField("target_addr", 0),
        IntField("from_value", 0),
        IntField("to_value", 0),
    ]


class BIPOutOfBandModification(Packet):
    name = "Out-of-Band Modification"
    fields_desc = [
        IntField("target_addr", 0),
        IntField("from_value", 0),
        IntField("to_value", 0),
    ]


class BIPPDUTransmission(Packet):
    name = "BIPPDUTransmission"
    fields_desc = [
        ByteField("pdu_type", 0),  # 1B offset 13
        IntField("pdu_id", 0),  # 4B offset 14-17
        ConditionalField(
            IntField("lte_rrc_msg_type", 0), lambda pkt: pkt.pdu_type == 0
        ),  # 4B offset 18-21
        ConditionalField(
            IntField("nr_rrc_msg_type", 0), lambda pkt: pkt.pdu_type == 1
        ),  # 4B offset 18-21
        ConditionalField(
            IntField("pdu_session_id", 0), lambda pkt: pkt.pdu_type == 2
        ),  # 4B offset 18-21 for Data PDU
        IntField("pdu_length", 0),  # 4B offset 22-25
    ]

    def guess_payload_class(self, payload: bytes) -> Packet:
        # PDU type is 0 or 1 (LTE / NR RRC cannot be determined by scapy)
        # We will use pycrate for that
        if self.pdu_type in [0,1]:
            return Raw

        # If the PDU type is 2 (Data)
        # It is IP so scapy will figure it out
        elif self.pdu_type == 2:
            version = (payload[0] >> 4) & 0xF  # Get the 4-bit IP version
            if version == 6:
                return IPv6
            elif version == 4:
                return IP
            else:
                return Raw  # Fallback to Raw

        return Packet.guess_payload_class(self, payload)


class BIPPDUTransmissionACK(Packet):
    name = "BIPPDUTransmissionACK"
    fields_desc = [
        IntField("ack_count", 0),
        PacketListField(
            "ack_items",
            None,
            IntField("ack_item", 0),
            count_from=lambda pkt: pkt.ack_count,
        ),
    ]

    def post_build(self, p, pay):
        if self.ack_count == 0:
            p = p[:13] + len(self.ack_items).to_bytes(4, "big") + p[17:]
        return p + pay


## TESTING ##

# # Bind the BIP protocol to UDP port 6897
# bind_layers(UDP, BIP, sport=6897, dport=6897)

# # Example packet pay
# load      = b'\x09\x01\x00\x01\x06\x00\x00\x00\x01\x00\x00\x00\xff\x02\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x000`\x00\x00\x00\x00\x08:\xff\xfe\x80\x00\x00\x00\x00\x00\x00BD\x8fk)*\xe0%\xff\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x85\x00\xa27\x00\x00\x00\x00'
# load = b"\x09\x01\x00\x01\x06\x00\x00\x00\x01\x00\x00\x00\xff\x01\000\000\000\000\000\000\000\a\000\000\000\035\024\000\006_\200\020^@\003@@<D\000\000\000\000\bP\331a\326K\201<<<<\000"

# packet = BIP(load)
# packet.show()
