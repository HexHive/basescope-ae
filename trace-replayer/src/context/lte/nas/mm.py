from typing import List, Dict
from context.lte.nas.sm import EPSBearer
from config.log_cfg import logger

# === Static Parameters ===
# For more options, and info on commonly shared ones with 5G
# have a look at the 5G version of the context.
class NASContext:

    ki: bytes
    op: bytes
    opc: bytes
    rand: bytes

    # AUTN = SEQ (XOR) ANONKEY || AMF || MAC
    autn_seq_xor_ak: bytes
    autn_amf: bytes
    autn_mac: bytes

    # Special parameter for LTE to resynchronize the SEQ on the SIM
    auts: bytes

    # Nonces for attachment
    nonce_mme: bytes # 4 bytes
    nonce_ue: bytes # 4 byte
    hash_mme: bytes # up to 7 bytes (hash over the last attach req or tau req)

    # still 0 is default for native
    tsc: int
    key_set_identifier: int

    # Shared to large extents, same architecture
    ck: bytes  
    ik: bytes 
    ak: bytes
    mac_a: bytes
    xres: bytes

    # EAP is not native for LTE, so it is not available

    sqn: int

    # Derived Keys in the core (differ from 5G)
    k_asme: bytes

    # NAS Encryption and Integrity Keys
    k_nas_enc: bytes  # Key for NAS Encryption
    k_nas_int: bytes  # Key for NAS Integrity

    # eNB key (for RRC and UP of the serving network)
    k_enb: bytes

    # International Mobile Subscriber Identity, defined in 3GPP TS 23.003
    # and IMEI Software Version
    # Strings are OK, since we don't use them for computation
    imei: str
    imeisv: str

    # International Mobile Subscriber Identity
    imsi: bytes

    # Temporary Mobile Subscriber Identity, changes after each registration update
    tmsi: bytes

    # Globally Unique AMF ID (Guami)
    # I think this can be random
    # Is built from AMF set ID, AMF Pointer, and AMF Region ID
    mme_code: int  # 16 bit
    mme_group_id: int  # 8 bit

    # UE Security Capabilities
    # MUST be REPLAYED in the Security Mode Command
    # They are for weird reasons stored in the NetworkCapabilities
    supported_security_algos: List[int]

    # Preferred Security Algorithms
    # Used for negotiation with the UE
    preferred_int_algo: int
    preferred_ciph_algo: int

    # Negotiated integrity and ciphering algorithms
    selected_security_int_algo: int
    selected_security_ciph_algo: int

    # Mobility Management Capabilities
    # Should not be too relevant for us
    ue_mm_capabilities: bytes

    # DL and UL Count (SQNs are separate)
    dl_sqn: int
    ul_sqn: int

    # Related to RRC
    ncc: int

    # Network Name (two versions)
    network_name_short: str
    network_name_long: str

    # === Dynamic Parameters ===

    # Timers
    # Something about keepalive, but not sure
    t3512_unit: int  # GPRS Timer 3 [5]
    t3512_value: int  # GPRS Timer 3 [9]

    # It should be a dict that has the PDU Session ID as the key
    eps_bearers: Dict[int, EPSBearer]

    # We should also keep the currently active session
    # This can of course be a list, but we will keep it simple
    active_eps_bearer: int

    # The servers that the UE is assigned to
    ipv4_dns_server0: bytes  # 4 bytes [mode 0xd]
    ipv4_dns_server1: bytes  # 4 bytes [mode 0xd]

    # DNN (Data Network Name)
    apn: str

    # MAC Security Option for 0 (no security)
    allow_zero: bool

    # Has authenticated
    authenticated: bool

    def __init__(
        self,
        ki: str = "",
        opc: str = "",
        rand: str = "",
        autn_seq_xor_ak: str = "",
        autn_amf: str = "",
        autn_mac: str = "",
        preferred_int_algo: int = 0,
        preferred_ciph_algo: int = 0,
        mme_code: int = 0,
        mme_group_id: int = 0,
        imei: str = "",
        imeisv: str = "",
        imsi: str = "",
        tmsi: int = 0,
        op: str = "",
        tsc: int = 0,
        key_set_identifier: int = 0x01,
        t3512_unit: int = 5,
        t3512_value: int = 9,
        allow_zero: bool = True,  # For our purposes we allow it but make strong note of it (should not happen)
        authenticated: bool = False,
    ):
        # == PINNED ==
        # Permanent Subscription Key
        self.ki = bytes.fromhex(ki)
        self.op = bytes.fromhex(op)  # We don't need this if we have the OPC
        self.opc = bytes.fromhex(opc)

        # == DYNAMIC | WRITE ==
        # Picked randomly or from a trace
        # Since it's the AMF that picks it, we can always use the same value
        self.rand = bytes.fromhex(rand)

        # == DYNAMIC | WRITE ==
        # The SIM card verifies this (mutual auth)
        # AUTN = SEQ (XOR) ANONKEY || AMF || MAC
        self.autn_seq_xor_ak = bytes.fromhex(autn_seq_xor_ak)
        self.autn_amf = bytes.fromhex(autn_amf)
        self.autn_mac = bytes.fromhex(autn_mac)


        # == DYNAMIC | WRITE ==
        # The AMF picks this, so we are free to choose
        self.tsc = tsc
        self.key_set_identifier = key_set_identifier

        # Set to 0, but we will change it when
        # deriving the keys from the OPC and Ki
        self.ck = self.ik = self.ak = b""
        self.mac_a = self.xres = b""

        # SIM Auth Sequence Number
        self.sqn = 0

        # Derived keys (from the core)
        self.k_asme = b""
        self.k_nas_enc = self.k_nas_int = b""
        self.k_enb = b""

        # Strings are OK
        self.imei = imei
        self.imeisv = imeisv

        # == PINNED ==
        # We are hard-coding this, because it is not changing for our UE
        # Also, we save ourselves from decrypting it from the SUCI, which is more intricate
        # imsi - 15 digits base 10; need to convert to ascii before usage.
        # in the 5GS Mobile Identity Message, it has a BCD format
        # (c.f. 9.11.3.4 5GS mobile identity)
        self.imsi = imsi.encode("ascii")

        # Not used (yet, will probably add the HN Public Key)
        self.suci = b""

        self.supported_security_algos = [0] * 32

        # == DYNAMIC | WRITE ==
        # The algorithms we prefer for the UE
        self.preferred_int_algo = preferred_int_algo
        self.preferred_ciph_algo = preferred_ciph_algo

        # Initially the algorithms are unconfigured
        self.selected_security_int_algo = 0
        self.selected_security_ciph_algo = 0

        # Same as for security capabilities
        self.ue_mm_capabilities = b""

        # SQNs for NAS messages init
        self.dl_sqn = 0
        self.ul_sqn = 0

        self.ncc = 0

        self.mme_group_id = mme_group_id
        self.mme_code = mme_code

        # LTE GUTI Format: (4-tup)
        # GUTI =[PLMN, MMEGroupID (uint16), MMECode (uint8), M-TMSI (uint32))
        # Or: GUTI =[MCC, MNC, MMEID, UEIdentity] (equivalent)

        # == DYNAMIC | WRITE ==
        # This is the last part of the GUTI
        self.tmsi = tmsi

        # == PINNED ==
        # Network Name for our network
        self.network_name_short = "BaseJMP"
        self.network_name_long = "BaseJMP Core Ltd."

        # Timers
        self.t3512_unit = t3512_unit
        self.t3512_value = t3512_value

        # No session (UE requests it)
        self.eps_bearers = {}
        self.active_eps_bearer = -1

        # Default DNS Servers
        self.ipv4_dns_server0 = b"\x08\x08\x08\x08"
        self.ipv4_dns_server1 = b"\x08\x08\x04\x04"

        # DNN
        self.apn = "internet"

        # Allow Zero Security
        self.allow_zero = allow_zero

        # Initialize k_asme
        self.k_asme = b""

        # Initialize auts
        self.auts = b""

        # Initialize nonces for attachment
        self.nonce_mme = b""
        self.nonce_ue = b""
        self.hash_mme = b""

        self.authenticated = authenticated

    def copy(self):
        new_nas = NASContext()
        new_nas.ki = self.ki
        new_nas.op = self.op
        new_nas.opc = self.opc

        new_nas.rand = self.rand
        new_nas.autn_seq_xor_ak = self.autn_seq_xor_ak
        new_nas.autn_amf = self.autn_amf
        new_nas.autn_mac = self.autn_mac

        new_nas.auts = self.auts

        new_nas.nonce_mme = self.nonce_mme
        new_nas.nonce_ue = self.nonce_ue
        new_nas.hash_mme = self.hash_mme

        new_nas.tsc = self.tsc
        new_nas.key_set_identifier = self.key_set_identifier

        new_nas.ck = self.ck
        new_nas.ik = self.ik
        new_nas.ak = self.ak
        new_nas.mac_a = self.mac_a
        new_nas.xres = self.xres

        new_nas.sqn = self.sqn

        new_nas.k_asme = self.k_asme

        new_nas.k_nas_enc = self.k_nas_enc
        new_nas.k_nas_int = self.k_nas_int

        new_nas.k_enb = self.k_enb

        new_nas.imei = self.imei
        new_nas.imeisv = self.imeisv

        new_nas.imsi = self.imsi
        new_nas.suci = self.suci

        new_nas.supported_security_algos = self.supported_security_algos.copy()

        new_nas.preferred_int_algo = self.preferred_int_algo
        new_nas.preferred_ciph_algo = self.preferred_ciph_algo

        new_nas.selected_security_int_algo = self.selected_security_int_algo
        new_nas.selected_security_ciph_algo = self.selected_security_ciph_algo

        new_nas.ue_mm_capabilities = self.ue_mm_capabilities

        new_nas.dl_sqn = self.dl_sqn
        new_nas.ul_sqn = self.ul_sqn

        new_nas.ncc = self.ncc

        new_nas.mme_group_id = self.mme_group_id
        new_nas.mme_code = self.mme_code

        new_nas.tmsi = self.tmsi

        new_nas.network_name_short = self.network_name_short
        new_nas.network_name_long = self.network_name_long

        new_nas.t3512_unit = self.t3512_unit
        new_nas.t3512_value = self.t3512_value

        new_nas.eps_bearers = self.eps_bearers.copy()
        new_nas.active_eps_bearer = self.active_eps_bearer

        new_nas.ipv4_dns_server0 = self.ipv4_dns_server0
        new_nas.ipv4_dns_server1 = self.ipv4_dns_server1

        new_nas.apn = self.apn
        new_nas.allow_zero = self.allow_zero

        new_nas.authenticated = self.authenticated

        return new_nas

    def configure_security_algos(self):
        # Check first, whether the UE supports the algorithms
        # That we want to use
        int_algo = self.preferred_int_algo
        ciph_algo = self.preferred_ciph_algo

        # 5G Encryption [0-7]
        # Set next highest supported algorithm (IA0 is always supported)
        while self.supported_security_algos[int_algo] != 1 and int_algo > 0:
            int_algo -= 1

        self.selected_security_int_algo = int_algo

        # 5G Integrity [8-15]
        # Set next highest supported algorithm (EA0 is always supported)
        while self.supported_security_algos[ciph_algo + 8] != 1 and ciph_algo > 0:
            ciph_algo -= 1

        self.selected_security_ciph_algo = ciph_algo

    # For the DL Count
    def get_next_dl_sqn(self):
        self.dl_sqn += 1
        return self.dl_sqn

    def update_dl_sqn(self, new_sqn):
        self.dl_sqn = new_sqn

    # For the UL Count
    def get_next_ul_sqn(self):
        self.ul_sqn += 1
        return self.ul_sqn

    def update_ul_sqn(self, new_sqn):
        self.ul_sqn = new_sqn

    def new_eps_bearer(self, session_id: int) -> EPSBearer:
        session = EPSBearer(session_id)

        # Check if the session already exists and panic if we re-create it
        # before removing it
        if session_id in self.eps_bearers:
            logger.error(f"Session {session_id} already exists... Continuing")

        # Otherwise, add the session, and return it
        self.eps_bearers[session_id] = session
        self.active_eps_bearer = session_id
        return session

    def get_eps_bearer(self, session_id: int):
        return self.eps_bearers[session_id]

    def get_active_eps_bearer(self):
        if self.active_eps_bearer < 0:
            logger.info("WARN: No active EPS Bearer. Creating..")
            # Create a session with a non-existing ID (will not be used in practice)
            self.new_eps_bearer(15)

        return self.eps_bearers[self.active_eps_bearer]
