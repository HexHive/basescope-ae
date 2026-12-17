from typing import List


class EPSBearer:
    # EPS Bearer ID (5-15 for dedicated bearers, 0-4 for default bearers)
    eps_bearer_id: int
    # Linked EPS Bearer ID (for dedicated bearers)
    linked_eps_bearer_id: int
    # Procedure transaction ID for bearer context procedures
    procedure_transaction_id: int

    # QoS parameters (for sake of completeness)
    qci: int  # QoS Class Identifier
    mbr_dl: int  # Maximum Bit Rate Downlink
    mbr_ul: int  # Maximum Bit Rate Uplink
    gbr_dl: int  # Guaranteed Bit Rate Downlink
    gbr_ul: int  # Guaranteed Bit Rate Uplink

    # APN (Access Point Name)
    dnn_apn: str  # 0..100 bytes

    # Bearer state
    bearer_state: int

    # Protocol Configuration Options
    pco: List[int]

    # Transaction Management
    def set_transaction_id(self, transaction_id: int):
        self.procedure_transaction_id = transaction_id

    def get_active_transaction_id(self) -> int:
        return self.procedure_transaction_id

    def fresh_transaction_id(self) -> int:
        # Rotate
        self.procedure_transaction_id = (self.procedure_transaction_id + 10) % 256
        return self.procedure_transaction_id

    # Protocol Configuration Options
    # The UE can request multiple, but we will for now support the following
    # - IPv4 and IPv4 DNS Servers
    ipv4_assignment: bytes  # 4 bytes
    ipv6_assignment: bytes  # 16 bytes
    protocol: int # 1 - ipv4 : 2 - ipv6 : 3 - 4&6

    def __init__(self, eps_bearer_id: int, is_default=True):
        self.eps_bearer_id = eps_bearer_id
        self.linked_eps_bearer_id = 0 if is_default else eps_bearer_id
        self.procedure_transaction_id = 0
        self.qci = 9  # Default QCI for internet access
        self.mbr_dl = 100000  # 100 kbps
        self.mbr_ul = 50000   # 50 kbps
        self.gbr_dl = 0       # No GBR by default
        self.gbr_ul = 0       # No GBR by default
        self.bearer_state = 0
        self.dnn_apn = "internet"
        self.ipv4_assignment = b"\xfa\xce\xfa\xce"
        self.ipv6_assignment = b"\xfe\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01"
        self.protocol = 1
        self.pco = []
