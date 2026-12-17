"""
NAS (Non-Access Stratum) Context
as specified in 3GPP TS 24.501. This context includes registration details,
security context, and mobility management information.

Sources for fields:
    - reading the Standards (TS 33.501, 38.331)
    - open5gs source code
    - srsRAN_project source code
    - UERANSIM source code
"""

from typing import List, Dict
from context.nr.nas.sm import PDUSession
from config.log_cfg import logger


# === Static Parameters ===
class NASContext:

    # Permanent Subscription Key
    # cf. TS 33.501 6.1.1
    ki: bytes

    # Operator Code (OP not Opc)
    # Highest level key (not on the SIM card)
    # We won't use this, since OPC is already available
    op: bytes

    # Operator Code
    # The OpC is computed from the Ki and the OP (or already known)
    # Stored in the SIM card
    # cf. TS 33.501 6.1.1
    opc: bytes

    # RAND: Random challenge value (16 bytes -> used in f2)
    rand: bytes

    # AUTN = SEQ (XOR) ANONKEY || AMF || MAC
    autn_seq_xor_ak: bytes  # 16 bytes - MUST use f5
    autn_amf: bytes  # 2 bytes (usually 0800 - should be fixed for authentication)
    autn_mac: bytes  # 8 bytes message authentication code

    # ABBA: Anti-Bidding down Between Architectures
    abba: bytes  # 2-255 bytes - MUST use f1

    # Type of Security Context
    # This is usually fixed to 0 for 5G (mapped, K_AMF)
    tsc: int
    # NAS Security Context
    # 0..7 (must be in sync) - similar to the security association of TLS
    key_set_identifier: int

    # Crypto Keys and Artifacts
    ck: bytes  # Ciphering Key (16 bytes)
    ik: bytes  # Integrity Key (16 bytes)
    ak: bytes  # Anonymity Key (6 bytes)
    mac_a: bytes  # Message Authentication Code for Core authentication (8 bytes)
    xres: bytes  # eXpected Response (16 bytes)
    xres_star: bytes  # eXpected Response Star (16 bytes) (RES in the Auth Rsp)

    # HXRES and HXRES*
    # Hashed eXpected Rsp* (16 LSB of SHA256(XRES*))
    hxres: bytes
    hxres_star: bytes

    # EAP specific parameters and keys
    eap_transaction_id: int # 8 bits
    eap_mk: bytes
    ck_prime: bytes
    ik_prime: bytes
    eap_emsk: bytes
    eap_k_aut: bytes

    # All keys in the key hierarchy
    # generation from EAP-AKA' (they
    # are distinct from the 5G AKA ones)
    eap_k_ausf: bytes
    eap_k_seaf: bytes
    eap_k_amf: bytes
    eap_k_nas_int: bytes
    eap_k_nas_enc: bytes

    # GNB key derived via EAP-AKA'
    eap_k_gnb: bytes

    # Sequence Number (SQN) for SIM Authentication
    # Monotonic counter stored in the SIM card, to prevent replay attacks
    # This should be not dynamic if we emulated the SIM-card as well,
    # or automate the replies
    sqn: int

    # Whether or not the keys were derived (auth ok)
    is_auth: bool

    # Derived Keys in the core
    k_ausf: bytes  # Key for the AUSF
    k_seaf: bytes  # Key for the SEAF
    k_amf: bytes  # Key for the AMF

    # NAS Encryption and Integrity Keys
    k_nas_enc: bytes  # Key for NAS Encryption
    k_nas_int: bytes  # Key for NAS Integrity

    # GNB key (for RRC and UP of the serving network)
    k_gnb: bytes

    # International Mobile Subscriber Identity, defined in 3GPP TS 23.003
    # and IMEI Software Version
    # Strings are OK, since we don't use them for computation
    imei: str
    imeisv: str

    # Subscription Permanent Identifier (SUPI - earlier: IMSI)
    supi: bytes
    # Subscription Concealed Identifier (SUCI)
    suci: bytes

    # UE Security Capabilities
    # MUST be REPLAYED in the Security Mode Command
    # TS 38.331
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

    # Next hop chaining count: INTEGER (0..7)
    # TODO: Figure this out!
    ncc: int

    # RINMR (Retransmission of the initial NAS message)
    # Requested by AMF, but the UE must account for it
    request_rinmr: bool

    # Actual rinmr status flag
    rinmr: bool

    # Globally Unique AMF ID (Guami)
    # I think this can be random
    # Is built from AMF set ID, AMF Pointer, and AMF Region ID
    amf_set_id: int  # 16 bit
    amf_pointer: int  # 8 bit
    amf_region_id: int  # 8 bit
    # GUTI = [AMFRegionID, AMFSetID, AMFPointer, TMSI]
    # Temporary Mobile Subscriber Identity, changes after each registration update
    tmsi: int

    # NGAP ue aggregate maximum bit rate (AMBR)
    uplink_dr: int
    downlink_dr: int

    # Network Name (two versions)
    network_name_short: str
    network_name_long: str

    # === Dynamic Parameters ===

    # Timers
    # Something about keepalive, but not sure
    t3512_unit: int  # GPRS Timer 3 [5]
    t3512_value: int  # GPRS Timer 3 [9]

    # It should be a dict that has the PDU Session ID as the key
    pdu_sessions: Dict[int, PDUSession]

    # We should also keep the currently active session
    # This can of course be a list, but we will keep it simple
    active_pdu_session: int

    # The servers that the UE is assigned to
    ipv4_dns_server0: bytes  # 4 bytes [mode 0xd]
    ipv4_dns_server1: bytes  # 4 bytes [mode 0xd]

    # DNN (Data Network Name)
    apn: str

    # MAC Security Option for 0 (no security)
    allow_zero: bool
    
    # auth
    authenticated: bool

    def __init__(
        self,
        ki: str = "",
        opc: str = "",
        rand: str = "",
        autn_seq_xor_ak: str = "",
        autn_amf: str = "",
        autn_mac: str = "",
        abba: str = "",
        preferred_int_algo: int = 0,
        preferred_ciph_algo: int = 0,
        amf_set_id: int = 0,
        amf_pointer_id: int = 0,
        amf_region_id: int = 0,
        req_rinmr: bool = False,
        imei: str = "",
        imeisv: str = "",
        supi: str = "",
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
        # Again the abba (which is mostly 0x0000) is picked by the AMF,
        # so we are free to choose
        self.abba = bytes.fromhex(abba)

        # == DYNAMIC | WRITE ==
        # The AMF picks this, so we are free to choose
        self.tsc = tsc
        self.key_set_identifier = key_set_identifier

        # Set to 0, but we will change it when
        # deriving the keys from the OPC and Ki
        self.ck = self.ik = self.ak = b""
        self.mac_a = self.xres = self.xres_star = self.hxres = self.hxres_star = b""

        # SIM Auth Sequence Number
        self.sqn = 0

        # EAP transaction number
        self.eap_transaction_id = 0
        # EAP keys and parameters
        self.eap_mk = self.ck_prime = self.ik_prime = self.eap_emsk = b""
        self.eap_k_aut = self.eap_k_ausf = self.eap_k_seaf = b""
        self.eap_k_amf = self.eap_k_nas_int = self.eap_k_nas_enc = b""
        self.eap_k_gnb = b""

        # Derived keys (from the core)
        self.k_ausf = self.k_seaf = self.k_amf = b""
        self.k_nas_enc = self.k_nas_int = b""
        self.k_gnb = b""

        # Strings are OK
        self.imei = imei
        self.imeisv = imeisv

        # == PINNED ==
        # We are hard-coding this, because it is not changing for our UE
        # Also, we save ourselves from decrypting it from the SUCI, which is more intricate
        # supi - 15 digits base 10; need to convert to ascii before usage.
        # in the 5GS Mobile Identity Message, it has a BCD format
        # (c.f. 9.11.3.4 5GS mobile identity)
        self.supi = supi.encode("ascii")

        # Not used (yet, will probably add the HN Public Key)
        self.suci = b""

        self.supported_security_algos = [0] * 32

        # == DYNAMIC | WRITE ==
        # The algorithms we prefer for the UE
        self.preferred_int_algo = preferred_int_algo
        self.preferred_ciph_algo = preferred_ciph_algo

        # No auth yet done
        self.is_auth = False

        # Initially the algorithms are unconfigured
        self.selected_security_int_algo = 0
        self.selected_security_ciph_algo = 0

        # Same as for security capabilities
        self.ue_mm_capabilities = b""

        # SQNs for NAS messages init
        self.dl_sqn = 0
        self.ul_sqn = 0

        # Next Hop chaining count (for AS)
        self.ncc = 0

        # == DYNAMIC | WRITE + READ ==
        # Initially the RINMR is False, because we havent
        # requested it. We have to track it for later
        self.request_rinmr = req_rinmr
        self.rinmr = False

        self.amf_pointer = amf_pointer_id
        self.amf_set_id = amf_set_id
        self.amf_region_id = amf_region_id

        # == DYNAMIC | WRITE ==
        # This is the last part of the GUTI
        self.tmsi = tmsi

        # TODO: Actually use them for the PDU Session
        # or just remove them
        self.uplink_dr = 0
        self.downlink_dr = 0

        # == PINNED ==
        # Network Name for our network
        self.network_name_short = "BaseJMP"
        self.network_name_long = "BaseJMP Core Ltd."

        # Timers
        self.t3512_unit = t3512_unit
        self.t3512_value = t3512_value

        # No session (UE requests it)
        self.pdu_sessions = {}
        self.active_pdu_session = -1

        # Default DNS Servers
        self.ipv4_dns_server0 = b"\x08\x08\x08\x08"
        self.ipv4_dns_server1 = b"\x08\x08\x04\x04"

        # DNN
        self.apn = "internet"

        # Allow Zero Security
        self.allow_zero = allow_zero

        # auth set to false 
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

        new_nas.abba = self.abba

        new_nas.tsc = self.tsc
        new_nas.key_set_identifier = self.key_set_identifier

        new_nas.ck = self.ck
        new_nas.ik = self.ik
        new_nas.ak = self.ak
        new_nas.mac_a = self.mac_a
        new_nas.xres = self.xres
        new_nas.xres_star = self.xres_star
        new_nas.hxres = self.hxres
        new_nas.hxres_star = self.hxres_star

        new_nas.sqn = self.sqn

        new_nas.eap_transaction_id = self.eap_transaction_id
        new_nas.eap_mk = self.eap_mk
        new_nas.ck_prime = self.ck_prime
        new_nas.ik_prime = self.ik_prime
        new_nas.eap_emsk = self.eap_emsk
        new_nas.eap_k_aut = self.eap_k_aut

        new_nas.eap_k_ausf = self.eap_k_ausf
        new_nas.eap_k_seaf = self.eap_k_seaf
        new_nas.eap_k_amf = self.eap_k_amf
        new_nas.eap_k_nas_int = self.eap_k_nas_int
        new_nas.eap_k_nas_enc = self.eap_k_nas_enc

        new_nas.eap_k_gnb = self.eap_k_gnb

        new_nas.k_ausf = self.k_ausf
        new_nas.k_seaf = self.k_seaf
        new_nas.k_amf = self.k_amf

        new_nas.k_nas_enc = self.k_nas_enc
        new_nas.k_nas_int = self.k_nas_int

        new_nas.k_gnb = self.k_gnb

        new_nas.imei = self.imei
        new_nas.imeisv = self.imeisv

        new_nas.supi = self.supi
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

        new_nas.request_rinmr = self.request_rinmr
        new_nas.rinmr = self.rinmr

        new_nas.amf_pointer = self.amf_pointer
        new_nas.amf_set_id = self.amf_set_id
        new_nas.amf_region_id = self.amf_region_id

        new_nas.tmsi = self.tmsi

        new_nas.uplink_dr = self.uplink_dr
        new_nas.downlink_dr = self.downlink_dr

        new_nas.network_name_short = self.network_name_short
        new_nas.network_name_long = self.network_name_long

        new_nas.t3512_unit = self.t3512_unit
        new_nas.t3512_value = self.t3512_value

        new_nas.pdu_sessions = self.pdu_sessions.copy()
        new_nas.active_pdu_session = self.active_pdu_session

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

    # For eap transactions
    def get_new_eap_tx_identifier(self):
        self.eap_transaction_id += 1 % 255
        return self.eap_transaction_id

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

    def get_guti(self):
        return self.amf_region_id + self.amf_set_id + self.tmsi

    def new_pdu_session(self, session_id: int) -> PDUSession:
        session = PDUSession(session_id)

        # Check if the session already exists and panic if we re-create it
        # before removing it
        if session_id in self.pdu_sessions:
            logger.error(f"Session {session_id} already exists... Continuing")

        # Otherwise, add the session, and return it
        self.pdu_sessions[session_id] = session
        self.active_pdu_session = session_id
        return session

    def get_pdu_session(self, session_id: int):
        sess = self.pdu_sessions.get(session_id)
        if sess is None:
            return self.new_pdu_session(session_id)
        else:
            return sess


    def get_active_pdu_session(self):
        if self.active_pdu_session < 0:
            logger.info("WARN: No active PDU session. Creating..")
            # Create a session with a non-existing ID (will not be used in practice)
            self.new_pdu_session(99)

        return self.pdu_sessions[self.active_pdu_session]
