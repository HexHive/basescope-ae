"""
NAS Session Management Context

Contains mainly QoS Information and PDU Session Information
Many sessions can be active at the same time or contained.
Currently, we only support one session at a time.
"""

from typing import List


# NOTE: According to TS24.501, there is a default rule that is always present
# for IP based services, so let's use this for now
# I bet there are bugs in UEs for this stuff. It is just atrocious
# This is basically some heap playground: You have Rule Operations:
# - Create, Delete, Modify
# - Replace QOS Rules inside the QoS Flow, add new ones, ....
# - In total 7 operations, I am 100% certain that this is a bug playground
# - Fuzzing the state in this area will probably lead to a lot of bugs
class QoSInfo:
    # In the standard, the different calsses, gbr, embb, ...
    fqi: int  # Quality of Service Indicator (class number)

    qos_rule_id: int

    packet_filter_id: int
    packet_filter_direction: int
    packet_filter_type: int  # 1...135

    precedence: int  # 0.255
    flow_seggregation: bool
    flow_id: int  # Same as 5g_qi

    def __init__(self):
        self.fqi = 9  # 9 non-GBR (guaranteed bit rate) (e.g. Video Streaming)
        self.qos_rule_id = 1  # Default rule ID
        self.packet_filter_id = 1  # Default filter ID
        self.packet_filter_direction = 3  # BI-DIRECTIONAL
        self.packet_filter_type = 1  # Match all
        self.precedence = 0  # 255 (lowest, but it is the only one)
        self.flow_seggregation = False
        self.flow_id = self.qos_rule_id


class PDUSession:
    # PDU Session ID; we have to take this from the PDU Session Establishment Request
    pdu_session_id: int
    # must be the same value for response
    # Using two methods to handle it
    procedure_transaction_id: int
    # PDU Session type
    pdu_session_type: int
    # QoS Rules
    qos_info: List[QoSInfo]
    # PDU Session Status
    pdu_session_status: int
    # PDU Session Cause
    pdu_session_cause: int
    # DNN Data Network Name; usually this is 'internet'
    dnn_apn: str  # 0..150 bytes
    # SSC Mode
    ssc_mode: int
    # 5GSM Capabilities (vec)
    caps: List[int]
    # Requested Protocol Configuration Options
    pco: List[int]

    # Transaction Management
    def set_transaction_id(self, transaction_id: int):
        self.procedure_transaction_id = transaction_id

    def get_active_transaction_id(self):
        return self.procedure_transaction_id

    def fresh_transaction_id(self):
        # Rotate
        self.procedure_transaction_id = (self.procedure_transaction_id + 10) % 256
        return self.procedure_transaction_id

    # Protocol Configuration Options
    # The UE can request multiple, but we will for now support the following
    # - IPv4 and IPv4 DNS Servers (I think 2 are necessary)
    ipv4_assignment: bytes  # 4 bytes [mode 0xa]
    ipv6_assignment: bytes  # 16 bytes [mode 0xa]

    def __init__(self, pdu_session_id: int):
        # Put a default value for the QoS Flow Identifier
        self.pdu_session_id = pdu_session_id
        self.qos_info = [QoSInfo()]
        self.procedure_transaction_id = 0
        self.pdu_session_status = 0
        # SSC mode 1.  NOT 0: the wire encoding only defines 1, 2 and 3 (24.501
        # 9.11.4.16), 0 is reserved -- and "Selected SSC mode" is a MANDATORY IE of the
        # PDU Session Establishment Accept, which generator.py builds straight from this
        # field.  The modem answered such an accept with 5GSM STATUS cause 96 "Invalid
        # mandatory information" and the session never came up.
        #
        # This default is what we SELECT when the UE expresses no preference, which is
        # this modem's actual behaviour: its Establishment Request leaves the SSCMode IE
        # transient.  When the UE does ask, handler.py overwrites this field with the
        # requested mode, so fixing the default cannot mask a real request.
        self.ssc_mode = 1
        self.dnn_apn = ""
        self.ipv4_assignment = b"\xfa\xce\xfa\xce"
        self.ipv6_assignment = (
            b"\xfe\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01"
        )
        self.pco = []
