"""
RRC Static Context parameters
> Not necessarily used for RRC only, but especially for RRC
"""

from typing import List


# === Static Parameters ===
# Cell configuration (what we advertise)
# and what the UE really cares about.
class RRCStaticContext:

    # 3-digit Mobile Country Code
    mcc: str
    # 2 or 3-digit Mobile Network Code
    mnc: str
    # PLMN ID
    plmn: str

    # SNN (Serving Network Name)
    # The format is defined in TS 24.501 9.12.1
    # 5G:mnc<mnc>.mcc<mcc>.3gppnetwork.org (mnc and mcc are 3 digits)
    snn: bytes

    # Tracking Area Code
    tac: int

    # NR Cell Identity (36-bit)
    nr_cell_identity: str

    # UAC (Uplink Access Category) Barring Info (bimap)
    # A 63 bit bitmap where each bit corresponds to a UAC category
    uac_barring_info: int

    # CellGroup ID (observed as 0)
    cell_group_id: int

    # S-NSSAI: Single Network Slice Selection Assistance Information
    # Contains the Slice/Service Type ids that we support for the UE
    # Must contain at least on element
    # Usually configured to be [1] (eMBB), but depends on the network
    # cf. TS 23.501
    snssai: List[int]

    # == DYNAMIC | WRITE ==
    # We are free to pick the UE's RNTI
    # unique UE identification used as an
    # identifier of RRC connection and scheduling
    c_rnti: int

    # It is used to identify the UE context in RRC_INACTIVE.
    full_i_rnti: int
    short_i_rnti: int

    def __init__(
        self,
        mcc: str = "",
        mnc: str = "",
        tac: str = "",
        nr_cell_identity: str = "",
        uac_barring_info: int = 0,
        cell_group_id: int = 0,
        snssai: List[int] = [1],
        c_rnti: int = 0xAAAA,
        i_rnti: int = 0xAABBCCDDEE,
    ):

        # == PINNED ==
        # Heavily dependent of the Core configuration
        # The UE generates the same values in memory
        self.mcc = mcc
        self.mnc = mnc
        self.plmn = f"{self.mcc}{self.mnc}"
        self.snn = f"5G:mnc{self.mnc.zfill(3)}.mcc{self.mcc.zfill(3)}.3gppnetwork.org"

        # == PINNED ==
        # This is GNB specific, and must be pinned
        self.tac = tac
        self.nr_cell_identity = nr_cell_identity

        # Keep those to (observed) default values
        self.uac_barring_info = uac_barring_info
        self.cell_group_id = cell_group_id
        self.snssai = snssai

        self.c_rnti = c_rnti

        # Short I-RNTI is 24 bits (not necessarily lower, just different)
        self.full_i_rnti = i_rnti & 0xFFFFFFFFFF  # 40 bits
        self.short_i_rnti = i_rnti & 0xFFFFFF  # 24 bits

    def verify_short_resume_identity(self, resumeID: int):
        return self.short_i_rnti == resumeID

    def verify_long_resume_identity(self, resumeID: int):
        return self.full_i_rnti == resumeID

    def verify_mcc(self, mcc: str):
        return len(mcc) == 3 and self.mcc == mcc

    def verify_mnc(self, mnc: str):
        return (len(mnc) == 2 or len(mnc) == 3) and self.mnc == mnc

    def copy(self):
        new_static_rrc = RRCStaticContext(
            mcc=self.mcc,
            mnc=self.mnc,
            tac=self.tac,
            nr_cell_identity=self.nr_cell_identity,
            uac_barring_info=self.uac_barring_info,
            cell_group_id=self.cell_group_id,
            snssai=self.snssai,
            c_rnti=self.c_rnti,
            i_rnti=self.full_i_rnti,
        )

        return new_static_rrc
