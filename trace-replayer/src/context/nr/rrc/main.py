"""
RRC (Radio Resource Control)
    - Relevant Specifications: 3GPP TS 38.331
"""

from .static import RRCStaticContext
from typing import Tuple, List


class RRCContext:

    # Holding the static parameters
    static: RRCStaticContext

    # Dynamic Parameters
    # The random value (0..2^39 -1) is used during connection setup if multiple UEs try to connect
    # The identity could also be the ng-5G-S-TMSI Part1 (cf. TS 38.331 5.3.3.3)
    # True: ng-5G-S-TMSI Part 1, False: Random Value
    ue_identity: Tuple[int, bool]

    # This one MUST be the same value for response messages
    # cf. TS 38.331 5.1.2
    # We have to pick one value, since the UE must reply.
    rrc_transaction_id: int

    # Selected PLMN Identity (MUST be 1, as we have only one PLMN)
    selected_plmn_identity: int

    # RRC Cryptographic Keys
    # Must be used with a PDCP layer and DRB/SRBs
    k_nr_rrc_int: bytes  # Integrity Key for RRC
    k_nr_rrc_enc: bytes  # Encryption Key for RRC

    # EAP-AKA' keys
    eap_k_nr_rrc_int: bytes
    eap_k_nr_rrc_enc: bytes

    # Selected algorithms
    # NIA0 not allowed under any circumstance
    # There is no negotiation necessary, we can just force
    # whatever the gNB decides for.
    selected_int_algo: int
    selected_enc_algo: int

    # SMC sent and response received
    smcmd_sent: bool
    smcmp_recv: bool

    ##############################

    def verify_transaction_id(self, transaction_id: int):
        return True # For incompatibility mitigation self.rrc_transaction_id == transaction_id

    def get_next_transaction_id(self):
        self.rrc_transaction_id = (self.rrc_transaction_id + 1) % 4
        return self.rrc_transaction_id

    def set_selected_plmn_identity(self, plmn_id: int):
        if plmn_id != 1:
            raise ValueError("Invalid PLMN Identity")

    def __init__(
        self,
        mcc: str = "",
        mnc: str = "",
        tac: str = "",
        nr_cell_identity: str = "",
        uac_barring_info: int = 0,
        cell_group_id: int = 0,
        snssai: List[int] = [],
        i_rnti: int = 0xAABBCCDDEE,
        c_rnti: int = 0xAAAA,
        integrity_algo: int = 0x0,
        encryption_algo: int = 0x0
    ):
        # Fresh transaction ID
        self.rrc_transaction_id = 0

        # Selected PLMN Identity (invalid by default, must be set)
        self.selected_plmn_identity = 0

        # UE Identity
        self.ue_identity = (0, False)

        # RRC Keys (empty by default)
        self.k_nr_rrc_int = b""
        self.k_nr_rrc_enc = b""

        self.eap_k_nr_rrc_enc = b""
        self.eap_k_nr_rrc_int = b""

        # Algorithms
        self.selected_int_algo = integrity_algo
        self.selected_enc_algo = encryption_algo

        # SMC stats
        self.smcmd_sent = False
        self.smcmp_recv = False

        # Static Parameters
        self.static = RRCStaticContext(
            mcc=mcc,
            mnc=mnc,
            tac=tac,
            nr_cell_identity=nr_cell_identity,
            uac_barring_info=uac_barring_info,
            cell_group_id=cell_group_id,
            snssai=snssai,
            i_rnti=i_rnti,
            c_rnti=c_rnti,
        )

    def copy(self):
        new_rrc = RRCContext()
        new_rrc.static = self.static.copy()

        new_rrc.ue_identity = self.ue_identity
        new_rrc.rrc_transaction_id = self.rrc_transaction_id
        new_rrc.selected_plmn_identity = self.selected_plmn_identity

        new_rrc.k_nr_rrc_int = self.k_nr_rrc_int
        new_rrc.k_nr_rrc_enc = self.k_nr_rrc_enc

        new_rrc.eap_k_nr_rrc_int = self.eap_k_nr_rrc_int
        new_rrc.eap_k_nr_rrc_enc = self.eap_k_nr_rrc_enc
        
        new_rrc.selected_int_algo = self.selected_int_algo
        new_rrc.selected_enc_algo = self.selected_enc_algo

        return new_rrc
