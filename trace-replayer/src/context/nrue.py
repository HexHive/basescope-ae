"""
The class maintains the overall context for communication with a 5G NR User Equipment (UE).
It is composed of various sub-contexts relevant to different protocol layers and aspects
of the UE's state, including RRC and NAS contexts.

We divide the context for a *pinned* UE into two main parts:
    - RRC context: Holds information related to the Radio Resource Control layer.
    - NAS context: Holds information related to the Non-Access Stratum layer.

Both layers have static and dynamic parameters:
    - Static parameters are UE dependent fixed values (e.g., PLMN ID, IMSI).
    - Dynamic parameters change as the UE changes state (e.g., cell ID, TMSI).
      They must be updated as the UE communicates with the network.
"""

import binascii
from context.nr.rrc.main import RRCContext
from context.nr.nas.main import NASContext
from context.nr.up.main import UPContext

from CryptoMobile.Milenage import Milenage

from Crypto.Hash import HMAC, SHA256
from config.trace_cfg import JmpTraceConfig
from config.log_cfg import logger
from context.ue import Context


class NRContext(Context):
    rrc_context: RRCContext
    nas_context: NASContext
    up_context: UPContext
    bin_path: str
    collect_out_of_band: bool

    def __init__(
        self,
        opc: str = "",
        ki: str = "",
        rand: str = "",
        autn_seq_xor_ak: str = "",
        autn_amf: str = "",
        autn_mac: str = "",
        abba: str = "",
        preferred_int_algo: int = -1,
        preferred_ciph_algo: int = -1,
        amf_set_id: int = -1,
        amf_pointer_id: int = -1,
        amf_region_id: int = -1,
        imei: str = "",
        imeisv: str = "",
        supi: str = "",
        mcc: str = "",
        mnc: str = "",
        tac: int = -1,
        cell_id: str = "",
        req_rinmr: bool = False,
        tmsi: int = -1,
        bin_path: str = "",
        collect_out_of_band = True,
    ):
        # Initialize the context.nrue with sub-contexts for RRC and NAS layers.
        self.rrc_context = RRCContext(
            mcc=mcc,
            mnc=mnc,
            tac=tac,
            nr_cell_identity=cell_id,
            uac_barring_info=0,
            cell_group_id=0,
            snssai=[1],
            c_rnti=0xAAAA,
            i_rnti=0xAABBCCDDEE,
        )
        self.nas_context = NASContext(
            ki=ki,
            opc=opc,
            rand=rand,
            autn_seq_xor_ak=autn_seq_xor_ak,
            autn_amf=autn_amf,
            autn_mac=autn_mac,
            abba=abba,
            preferred_int_algo=preferred_int_algo,
            preferred_ciph_algo=preferred_ciph_algo,
            amf_set_id=amf_set_id,
            amf_pointer_id=amf_pointer_id,
            amf_region_id=amf_region_id,
            req_rinmr=req_rinmr,
            imei=imei,
            imeisv=imeisv,
            supi=supi,
            tmsi=tmsi,
        )
        self.up_context = UPContext()
        self.bin_path = bin_path
        self.collect_out_of_band = collect_out_of_band


        # Absolutely hacked!
        if supi.startswith("001030"): #  123456743":
            logger.error("===== CRYPTOGRAPHIC HACKED CONTEXT =====")
            self.hack_nas_context_keys()
            self.show_cryptographic_context()


        # Generate the NAS context keys
        # We have RAND and AUTN at our disposal
        # Check for copy constructor
        #if ki != "":
        #    self.generate_nas_context_keys()

    @staticmethod
    def from_config(config: JmpTraceConfig):
        # Call the main constructor with the parameters from the config
        return NRContext(
            ki=config.ue_crypto.ki,
            opc=config.ue_crypto.opc,
            rand=config.ue_crypto.nas["rand"],
            autn_seq_xor_ak=config.ue_crypto.nas["autn"]["autn_seq_xor_ak"],
            autn_amf=config.ue_crypto.nas["autn"]["autn_amf"],
            autn_mac=config.ue_crypto.nas["autn"]["autn_mac"],
            abba=config.ue_crypto.nas["abba"],
            preferred_int_algo=config.ue_crypto.nas["preferred_int_algo"],
            preferred_ciph_algo=config.ue_crypto.nas["preferred_ciph_algo"],
            amf_set_id=config.guami.amf_set_id,
            amf_pointer_id=config.guami.amf_pointer_id,
            amf_region_id=config.guami.amf_region_id,
            imei=config.me.imei,
            imeisv=config.me.imeisv,
            supi=config.usim.supi,
            mcc=config.core.mcc,
            mnc=config.core.mnc,
            tac=config.core.tac,
            cell_id=config.core.cell_id,
            req_rinmr=config.core.req_rinmr,
            tmsi=config.me.tmsi,
            bin_path=config.target.binary,
            collect_out_of_band=config.target.outofband,
        )

    def copy(self) -> "NRContext":
        # Create a new context with the same parameters
        new_ctx = NRContext()

        # (1) [NAS] Copy field by field
        new_ctx.nas_context = self.nas_context.copy()
        # (2) [RRC] Copy field by field
        new_ctx.rrc_context = self.rrc_context.copy()
        # (3) [UP] Copy field by field
        new_ctx.up_context = self.up_context.copy()

        # Bin
        new_ctx.bin_path = self.bin_path
        new_ctx.collect_out_of_band = self.collect_out_of_band

        return new_ctx

    def show_cryptographic_context(self):
        logger.debug("===== CRYPTOGRAPHIC CONTEXT =====")

        logger.debug(f"RAND       : {binascii.hexlify(self.nas_context.rand)}")
        logger.debug(f"AUTN       : {
                binascii.hexlify(
                    self.nas_context.autn_seq_xor_ak
                    + self.nas_context.autn_amf
                    + self.nas_context.autn_mac
                )
            }"
        )
        logger.debug(f"ABBA       : {binascii.hexlify(self.nas_context.abba)}")
        logger.debug(
            f"Pref Sec   : C: {self.nas_context.preferred_ciph_algo}, I: {self.nas_context.preferred_int_algo}"
        )
        logger.debug(f"KSI        : {self.nas_context.key_set_identifier}")
        logger.debug(
            f"(I|C) Alg  : ({self.nas_context.selected_security_int_algo}|{self.nas_context.selected_security_ciph_algo})"
        )

        # Cryptographic Keys from Milenage suite
        logger.debug(f"MAC_A  (f1): {binascii.hexlify(self.nas_context.mac_a)}")
        logger.debug(f"XRES   (f2): {binascii.hexlify(self.nas_context.xres)}")
        logger.debug(f"XRES*      : {binascii.hexlify(self.nas_context.xres_star)}")
        logger.debug(f"CK     (f3): {binascii.hexlify(self.nas_context.ck)}")
        logger.debug(f"IK     (f4): {binascii.hexlify(self.nas_context.ik)}")
        logger.debug(f"AK     (f5): {binascii.hexlify(self.nas_context.ak)}")
        logger.debug(f"CK'   (EAP): {binascii.hexlify(self.nas_context.ck_prime)}")
        logger.debug(f"IK'   (EAP): {binascii.hexlify(self.nas_context.ik_prime)}")

        # HXRES* is computed from XRES*
        logger.debug(f"HXRES*     : {binascii.hexlify(self.nas_context.hxres_star)}")

        # Derived Keys in the core
        logger.debug(f"K_AUSF     : {binascii.hexlify(self.nas_context.k_ausf)}")
        logger.debug(f"K_SEAF     : {binascii.hexlify(self.nas_context.k_seaf)}")
        logger.debug(f"K_AMF      : {binascii.hexlify(self.nas_context.k_amf)}")

        # KAUT and EMSK from EAP authentication (mirror to the other keys)
        logger.debug(f"EAP K_AUT  : {binascii.hexlify(self.nas_context.eap_k_aut)}")
        logger.debug(f"EAP EMSK   : {binascii.hexlify(self.nas_context.eap_emsk)}")
        logger.debug(f"EAP K_AUSF : {binascii.hexlify(self.nas_context.eap_k_ausf)}")
        logger.debug(f"EAP K_SEAF : {binascii.hexlify(self.nas_context.eap_k_seaf)}")
        logger.debug(f"EAP K_AMF  : {binascii.hexlify(self.nas_context.eap_k_amf)}")

        # Derived keys for NAS (dynamically generated, so we can't show them here)
        # logger.debug(f"K_NAS_ENC  : {binascii.hexlify(ue.nas_context.k_nas_enc)}")
        # logger.debug(f"K_NAS_INT  : {binascii.hexlify(ue.nas_context.k_nas_int)}")
        # logger.debug(f"EAP NAS_ENC: {binascii.hexlify(ue.nas_context.eap_k_nas_enc)}")
        # logger.debug(f"EAP NAS_INT: {binascii.hexlify(ue.nas_context.eap_k_nas_int)}")

    def hack_nas_context_keys(self):
        # Hard coded into the shellcode ..
        mil = Milenage(None)
        mil.set_opc(self.nas_context.opc)
        #self.nas_context.rand = bytes.fromhex("1e317f9259752dd469ad34d2e3f6dd0f")

        (xres, ck, ik, ak) = mil.f2345(self.nas_context.ki, self.nas_context.rand)
        self.nas_context.xres = xres
        self.nas_context.ck = ck
        self.nas_context.ik = ik
        self.nas_context.ak = ak
        self.generate_xres_xres_star()

        logger.info(f"CK: {binascii.hexlify(ck)}\nIK: {binascii.hexlify(ik)}\nXRES: {binascii.hexlify(xres)}\nAK: {binascii.hexlify(ak)}\nXRES*: {binascii.hexlify(self.nas_context.xres_star)}")
        #logger.info("ECK: {3008a44c405f3831e975dccbe0fd745c}\nEIK: {0d3ac0a4c50b0722e713279d1d2d895f}\nEXRES: {??}\nERES*: {1981d745bd60a07701f75aca405602d3}")

        # Sent OTA... we should be able to get it from our function ...
        self.generate_k_amf()

        self.nas_context.selected_security_ciph_algo = 0
        self.nas_context.selected_security_int_algo = 2
        self.nas_context.key_set_identifier = 0
        self.nas_context.supported_security_algos = [1] * 4 + [0] * 4 + [1] * 4 + [0] * 4

        self.derive_nas_keys()
        #self.nas_context.k_nas_int=bytes.fromhex("613579FFFCE5CCD94B864169DEBE241D")
        #self.nas_context.k_nas_enc=bytes.fromhex("C9B8DD622F3402D7E1160354F52AB6C8")
        logger.debug(f"NAS_ENC     :{binascii.hexlify(self.nas_context.k_nas_enc)}")
        logger.debug(f"NAS_INT     :{binascii.hexlify(self.nas_context.k_nas_int)}")
        #exit()

    def generate_nas_context_keys(self):
        # Generate all the keys from the root key (K)
        mil = Milenage(None)
        mil.set_opc(self.nas_context.opc)

        # As a reference, the following keys are generated:
        # c.f. 33.501 (A.8 Algorithm key derivation functions)

        # Initial Authentication
        # MAC_A = f1 (K, AUTN_AMF, SEQ, RAND) # Network authentication
        # RES = f2 (K, RAND) # User authentication
        # CK = f3 (K, RAND) # Cipher key (for derivation of later keys)
        # IK = f4 (K, RAND) # Integrity key (for derivation of later keys)
        # AK = f5 (K, RAND) # Anonymity key, for encrypting the SQN (SQN^AK)

        #  Resynchronisation
        # MAC_S = f1* (K, RAND) # re-synchronisation Network authentication
        # AK = f5* (K, RAND) # re-synchronisation where the AK for SQN is computed

        # Get the XRES, CK, IK, AK (since we are on the Core Network side)
        (xres, ck, ik, ak) = mil.f2345(self.nas_context.ki, self.nas_context.rand)
        seq = bytes(a ^ b for a, b in zip(ak, self.nas_context.autn_seq_xor_ak))

        mac_a = mil.f1(
            self.nas_context.ki, self.nas_context.rand, seq, self.nas_context.autn_amf
        )

        self.nas_context.xres = xres
        self.nas_context.ck = ck
        self.nas_context.ik = ik
        self.nas_context.ak = ak
        self.nas_context.mac_a = mac_a
        self.nas_context.seq = seq

        # Compute the XRES* from XRES
        # as well as the HXRES* from XRES* (no key specified)
        self.generate_xres_xres_star()

        # Since we know the SUPI, we can compute the Core Network exchanged Keys
        # most importantly, the K_AMF
        self.generate_k_amf()

        # We also want to generate EAP specific keys, especially
        # CK' and IK'. Although we can have either EAP or 5G AKA,
        # we just generate both keys and pick at encryption time the
        # chose one. This makes our framework more versatile.
        self.generate_eap_k_amf()

    def generate_eap_k_amf(self):
        # First derive CK' and IK' from CK and IK (c.f. TS 33.501 A.2)
        # - FC = 0x20
        # - P0 = value of access network identity (SNN) but must be 'normalized'
        # - L0 = length of P0
        # - P1 = SQN xor AK (SQNxorAK)
        # - L1 = lenth of P0 (0x00 0x06)
        # - Input Key is the concatenation CK || IK

        input_string = (
            b"\x20"
            + self.rrc_context.static.snn.encode("ascii")
            + len(self.rrc_context.static.snn).to_bytes(2, byteorder="big")
            + self.nas_context.autn_seq_xor_ak
            + len(self.nas_context.autn_seq_xor_ak).to_bytes(2, byteorder="big")
        )
        logger.debug(f"Input string for CK' and IK': {binascii.hexlify(input_string)}")

        input_key = self.nas_context.ck + self.nas_context.ik
        logger.debug(f"Input Key (CK' and IK'): {binascii.hexlify(input_key)}")

        # Now derive the keys where [128 most significant bits = CK']
        # and [128 least significant bits = IK']
        ck_prime_ik_prime = bytes.fromhex(
            HMAC.new(input_key, input_string, SHA256).hexdigest()
        )
        ck_prime = ck_prime_ik_prime[:16]
        ik_prime = ck_prime_ik_prime[16:]

        self.nas_context.ik_prime = ik_prime
        self.nas_context.ck_prime = ck_prime

        # Now we can compute MK (TS 33.501 F.3)
        # MK = PRF'(IK'|CK',"EAP-AKA'"|Identity)).
        # where Identity is taken from the EAP-Response/Identity or
        # EAP-Response/AKA-Identity AT_IDENTITY attribute sent by the peer.
        mk_input_key = ik_prime + ck_prime
        mk_input_string = "EAP-AKA'".encode("ascii") + self.nas_context.supi

        # Now we dont use HMAC but PRF prime for key derivation
        # We expect a 208 byte output for MK
        output_length = 208
        rounds = int(output_length / 32) + 1

        # The key generation for the EMSK is *not* defined in TS 33.501
        # but in RFC 5448, where PRF' and all the inputs are mentioned.

        #     PRF'(K,S) = T1 | T2 | T3 | T4 | ...
        #       where:
        #       T1 = HMAC-SHA-256 (K, S | 0x01)
        #       T2 = HMAC-SHA-256 (K, T1 | S | 0x02)
        #       T3 = HMAC-SHA-256 (K, T2 | S | 0x03)
        #       T4 = HMAC-SHA-256 (K, T3 | S | 0x04)
        #       ...
        #    PRF' produces as many bits of output as is needed.  HMAC-SHA-256 is
        #    the application of HMAC [RFC2104] to SHA-256.

        # c.f. 3.4.1
        mk = []

        for ind in range(rounds):
            round_index = ind + 1
            if ind == 0:
                # Take the input and the index + 1
                round_input = mk_input_string + round_index.to_bytes(1, byteorder="big")
            else:
                # Tn = HMAC-SHA-256(K, Tn-1 | S | n)
                round_input = (
                    mk[ind - 1]
                    + mk_input_key
                    + round_index.to_bytes(1, byteorder="big")
                )

            # compute the sha256 hash for the curent round
            mk.append(
                bytes.fromhex(HMAC.new(mk_input_key, round_input, SHA256).hexdigest())
            )

        # Fold the output
        mk_output = b"".join(mk)[:output_length]
        self.nas_context.eap_mk = mk_output

        # From RFC 5448 (3.3):
        # In this case, MK is derived and used as follows:
        #
        #    MK = PRF'(IK'|CK',"EAP-AKA'"|Identity)
        #    K_encr = MK[0..127] (for AT_ENCR_DATA, unused)
        #    K_aut  = MK[128..383]
        #    K_re   = MK[384..639] (rekeying, unused)
        #    MSK    = MK[640..1151]
        #    EMSK   = MK[1152..1663]

        # kaut is used for mac computation
        k_aut = self.nas_context.eap_mk[16:48]

        # the emsk is 512 bits (i.e. 64 bytes)
        # octets 144 up to 207 (included)
        # where the upper 256 bits are the K_ausf
        emsk = self.nas_context.eap_mk[144:208]

        # This is the eap ausf != 5G AKA ausf!
        eap_k_ausf = emsk[:32]

        self.nas_context.eap_emsk = emsk
        self.nas_context.eap_k_aut = k_aut
        self.nas_context.eap_k_ausf = eap_k_ausf

        # Finally compute the eap seaf != 5G AKA seaf and eap AMF
        # they share the same algorithm for computation though.

        # EAP_K_SEAF
        # IN: (0x6c || Serving Network Name (BE) || Length of Serving Network Name)
        # KEY: K_AUSF
        snn: bytes = self.rrc_context.static.snn.encode("ascii")
        input_string = b"\x6c" + snn + len(snn).to_bytes(2, byteorder="big")
        input_key = self.nas_context.eap_k_ausf
        eap_k_seaf = bytes.fromhex(
            HMAC.new(input_key, input_string, SHA256).hexdigest()
        )
        self.nas_context.eap_k_seaf = eap_k_seaf

        supi = self.nas_context.supi
        abba = self.nas_context.abba

        # EAP_K_AMF
        # IN: (0x6d || IMSI or NAI or CGI or GLI || Length of IMSI or NAI or CGI or GLI || ABBA || Length of ABBA)
        input_string = (
            b"\x6d"
            + supi
            + len(supi).to_bytes(2, byteorder="big")
            + abba
            + len(abba).to_bytes(2, byteorder="big")
        )
        input_key = eap_k_seaf
        eap_k_amf = bytes.fromhex(HMAC.new(input_key, input_string, SHA256).hexdigest())
        self.nas_context.eap_k_amf = eap_k_amf

    def generate_xres_xres_star(self):
        # -FC = 0x6B,
        # -P0 = serving network name,
        # -L0 = length of the serving network name (variable length as specified in 24.501 [35]),
        # -P1 = RAND,
        # -L1 = length of RAND (i.e. 0x00 0x10),
        # -P2 = RES or XRES,
        # -L2 = length RES or XRES (i.e. variable length between 0x00 0x04 and 0x00 0x10).
        # The (X)RES* is identified with the 128 least significant bits of the output of the KDF.

        input_string = (
            b"\x6b"
            + self.rrc_context.static.snn.encode("ascii")
            + len(self.rrc_context.static.snn).to_bytes(2, byteorder="big")
            + self.nas_context.rand
            + len(self.nas_context.rand).to_bytes(2, byteorder="big")
            + self.nas_context.xres
            + len(self.nas_context.xres).to_bytes(2, byteorder="big")
        )

        input_key = self.nas_context.ck + self.nas_context.ik
        logger.debug(f"Input Key: {binascii.hexlify(input_key)}")

        # Compute the XRES* from XRES
        xres_star = bytes.fromhex(HMAC.new(input_key, input_string, SHA256).hexdigest())
        logger.debug(f"XRES*: {binascii.hexlify(xres_star)}")
        # Take 16 LSBs of output as XRES*
        self.nas_context.xres_star = xres_star[16:32]

        # Compute the HXRES* from XRES* (no key specified)
        input_string = self.nas_context.rand + self.nas_context.xres_star
        # Compute regular SHA-256
        hxres_star = bytes.fromhex(SHA256.new(input_string).hexdigest())
        # Take 16 LSBs of HRES*
        self.nas_context.hxres_star = hxres_star[16:32]

    # === AUTHENTICATION REQUEST ===
    # Input is concatenation of things specified in TS 33.220 (clause B.2.ff)
    # Function for computation: derived key = HMAC-SHA-256 ( Key , S )
    def generate_k_amf(self):
        snn: bytes = self.rrc_context.static.snn.encode("ascii")
        sqn_xor_ak: bytes = self.nas_context.autn_seq_xor_ak
        ik: bytes = self.nas_context.ik
        ck: bytes = self.nas_context.ck

        # K_AUSF
        # IN: SNN || SQN^AK
        # KEY: CK || IK
        input_string = (
            b"\x6a"
            + snn
            + len(snn).to_bytes(2, byteorder="big")
            + sqn_xor_ak
            + len(sqn_xor_ak).to_bytes(2, byteorder="big")
        )
        input_key = ck + ik
        k_ausf = bytes.fromhex(HMAC.new(input_key, input_string, SHA256).hexdigest())
        self.nas_context.k_ausf = k_ausf

        # K_SEAF
        # IN: (0x6c || Serving Network Name (BE) || Length of Serving Network Name)
        # KEY: K_AUSF
        input_string = b"\x6c" + snn + len(snn).to_bytes(2, byteorder="big")
        input_key = k_ausf
        k_seaf = bytes.fromhex(HMAC.new(input_key, input_string, SHA256).hexdigest())
        self.nas_context.k_seaf = k_seaf

        supi = self.nas_context.supi
        abba = self.nas_context.abba

        # K_AMF
        # IN: (0x6d || IMSI or NAI or CGI or GLI || Length of IMSI or NAI or CGI or GLI || ABBA || Length of ABBA)
        input_string = (
            b"\x6d"
            + supi
            + len(supi).to_bytes(2, byteorder="big")
            + abba
            + len(abba).to_bytes(2, byteorder="big")
        )
        input_key = k_seaf
        kamf = bytes.fromhex(HMAC.new(input_key, input_string, SHA256).hexdigest())
        self.nas_context.k_amf = kamf

    # Assume that the function is called ONLY once the
    # algorithms are set, otherwise the generated keys
    # will be incorrect.
    #
    #  == Encryption/Decryption and Integrity Protection ==
    # 0 = Null Cipher
    # 1 = SNOW3G
    # 2 = AES
    # 3 = ZUC
    #
    # Derivation in 33.501 (A.8 Algorithm key derivation functions)
    #
    # - For the derivation of integrity and ciphering keys used between
    # the UE and gNB, the input key shall be the 256-bit K_gNB.
    # - For the derivation of integrity and ciphering keys used between
    # the UE and AMF, the input key shall be the 256-bit K_AMF.
    def derive_nas_keys(self):
        # Otherwise, we need to derive the keys
        self.nas_context.is_auth = True

        # K_NAS_ENC_ALG has identity 0x01
        k_nas_enc_alg = 0x01
        # K_NAS_INT_ALG has identity 0x02
        k_nas_int_alg = 0x02

        # Start with NAS encryption
        if self.nas_context.selected_security_ciph_algo == 0:
            logger.debug("No ciphering!")
        else:
            input_string = (
                b"\x69"
                + k_nas_enc_alg.to_bytes(1, byteorder="big")
                + b"\x00\x01"
                + self.nas_context.selected_security_ciph_algo.to_bytes(
                    1, byteorder="big"
                )
                + b"\x00\x01"
            )
            logger.debug(f"NAS Key Input String: {binascii.hexlify(input_string)}")

            # We can only use the K_AMF key, *after* the auth_req
            input_key = self.nas_context.k_amf
            input_key_eap = self.nas_context.eap_k_amf

            # The hash is not the output, but the 16 LSBs of the output
            k_nas_enc = bytes.fromhex(
                HMAC.new(input_key, input_string, SHA256).hexdigest()
            )
            eap_k_nas_enc = bytes.fromhex(
                HMAC.new(input_key_eap, input_string, SHA256).hexdigest()
            )
            self.nas_context.k_nas_enc = k_nas_enc[16:32]
            self.nas_context.eap_k_nas_enc = eap_k_nas_enc[16:32]

            logger.debug(f"NAS_ENC     :{binascii.hexlify(self.nas_context.k_nas_enc)}")
            logger.debug(
                f"EAP NAS_ENC : {binascii.hexlify(self.nas_context.eap_k_nas_enc)}"
            )

        if self.nas_context.selected_security_int_algo == 0:
            pass
            logger.debug("No integrity protection!")
        else:
            # Now do the same for NAS integrity
            input_string = (
                b"\x69"
                + k_nas_int_alg.to_bytes(1, byteorder="big")
                + b"\x00\x01"
                + self.nas_context.selected_security_int_algo.to_bytes(
                    1, byteorder="big"
                )
                + b"\x00\x01"
            )

            # The K_AMF key is used here as well, and also the output is the 16 LSBs
            input_key = self.nas_context.k_amf
            eap_input_key = self.nas_context.eap_k_amf

            k_nas_int = bytes.fromhex(
                HMAC.new(input_key, input_string, SHA256).hexdigest()
            )
            eap_k_nas_int = bytes.fromhex(
                HMAC.new(eap_input_key, input_string, SHA256).hexdigest()
            )
            self.nas_context.k_nas_int = k_nas_int[16:32]
            self.nas_context.eap_k_nas_int = eap_k_nas_int[16:32]

            # Show the keys (dynamically generated)
            logger.debug(
                f"NAS_INT     : {binascii.hexlify(self.nas_context.k_nas_int)}"
            )
            logger.debug(
                f"EAP NAS_INT : {binascii.hexlify(self.nas_context.eap_k_nas_int)}"
            )

        return

    # Derives the K_gnb, which takes the current DL_COUNT into account
    # (ue's UL_COUNT which is 24 bits (not 32 @ SRSUE))
    # Every time we send an RRC security mode command, this must be re-generated,
    # since the count might have changed.
    def derive_as_keys(self):
        # TS 33.501 A.9: K_gNB = KDF(K_AMF, FC=0x6E, P0=UPLINK NAS COUNT, L0=0x0004,
        # P1=access-type, L1=0x0001).  P0 is the UPLINK NAS COUNT encoded in FOUR bytes.
        # Fixed against a conformant modem (Quectel/UNISOC UDX710 HW SEC): this used to
        # read the DOWNLINK count (dl_sqn) and encode it in TWO bytes -- both non-standard,
        # so K_gNB (and every AS key off it) was wrong and the UE integrity check on the
        # AS RRC SecurityModeCommand failed (SecurityModeFailure at WAIT_INTEGRITY_CHECK).
        # Software basebands that share the same shortcut accepted it; real hardware does
        # not.  Cross-checked bit-exact against harness2 sec_kdf.derive_kgnb(ul_nas_count).
        ul_count = self.nas_context.ul_sqn & 0xFFFFFFFF

        # 3gpp access (c.f. TS33.501 A.9)
        access_type = b"\x01"

        input_string = (
            b"\x6e"
            + ul_count.to_bytes(4, byteorder="big")
            + b"\x00\x04"
            + access_type
            + b"\x00\x01"
        )

        input_key = self.nas_context.k_amf
        eap_input_key = self.nas_context.eap_k_amf

        k_gnb = bytes.fromhex(HMAC.new(input_key, input_string, SHA256).hexdigest())
        eap_k_gnb = bytes.fromhex(
            HMAC.new(eap_input_key, input_string, SHA256).hexdigest()
        )

        # Assign them (they have size 256 bits, so no trucation)
        self.nas_context.k_gnb = k_gnb
        self.nas_context.eap_k_gnb = eap_k_gnb

        # Show the keys (dynamically generated)
        logger.debug(f"K_GNB       : {binascii.hexlify(self.nas_context.k_gnb)}")
        logger.debug(f"EAP K_GNB   : {binascii.hexlify(self.nas_context.eap_k_gnb)}")

        # Now, the remaining keys (RRC int and enc, UP int and enc)
        # == RRC ==

        RRC_ENC_KEY_IDENTIFIER = 0x03
        RRC_INT_KEY_IDENTIFIER = 0x04
        UP_ENC_KEY_IDENTIFIER = 0x05
        UP_INT_KEY_IDENTIFIER = 0x06

        b_rrc_enc_algo = self.rrc_context.selected_enc_algo.to_bytes(1, byteorder="big")

        input_string_rrc_enc = (
            b"\x69"
            + RRC_ENC_KEY_IDENTIFIER.to_bytes(1, byteorder="big")
            + b"\x00\x01"
            + b_rrc_enc_algo
            + b"\x00\x01"
        )
        input_key = k_gnb
        eap_input_key = eap_k_gnb

        k_nr_rrc_enc = bytes.fromhex(
            HMAC.new(input_key, input_string_rrc_enc, SHA256).hexdigest()
        )
        eap_k_nr_rrc_enc = bytes.fromhex(
            HMAC.new(eap_input_key, input_string, SHA256).hexdigest()
        )

        self.rrc_context.k_nr_rrc_enc = k_nr_rrc_enc[16:32]
        self.rrc_context.eap_k_nr_rrc_enc = eap_k_nr_rrc_enc[16:32]

        b_rrc_int_alg = self.rrc_context.selected_int_algo.to_bytes(1, byteorder="big")

        # Reuse the (eap_)k_gnb from now on as the source key
        input_string_rrc_int = (
            b"\x69"
            + RRC_INT_KEY_IDENTIFIER.to_bytes(1, byteorder="big")
            + b"\x00\x01"
            + b_rrc_int_alg
            + b"\x00\x01"
        )
        k_nr_rrc_int = bytes.fromhex(
            HMAC.new(input_key, input_string_rrc_int, SHA256).hexdigest()
        )
        eap_k_nr_rrc_int = bytes.fromhex(
            HMAC.new(eap_input_key, input_string_rrc_int, SHA256).hexdigest()
        )

        self.rrc_context.k_nr_rrc_int = k_nr_rrc_int[16:32]
        self.rrc_context.eap_k_nr_rrc_int = eap_k_nr_rrc_int[16:32]

        # == UP ==
        input_string_up_enc = (
            b"\x69"
            + UP_ENC_KEY_IDENTIFIER.to_bytes(1, byteorder="big")
            + b"\x00\x01"
            + self.rrc_context.selected_enc_algo.to_bytes(1, byteorder="big")
            + b"\x00\x01"
        )

        k_nr_up_enc = bytes.fromhex(
            HMAC.new(input_key, input_string_up_enc, SHA256).hexdigest()
        )
        eap_k_nr_up_enc = bytes.fromhex(
            HMAC.new(eap_input_key, input_string_up_enc, SHA256).hexdigest()
        )

        self.up_context.k_nr_up_enc = k_nr_up_enc[16:32]
        self.up_context.eap_k_nr_up_enc = eap_k_nr_up_enc[16:32]

        input_string_up_int = (
            b"\x69"
            + UP_INT_KEY_IDENTIFIER.to_bytes(1, byteorder="big")
            + b"\x00\x01"
            + self.rrc_context.selected_int_algo.to_bytes(1, byteorder="big")
            + b"\x00\x01"
        )

        k_nr_up_int = bytes.fromhex(
            HMAC.new(input_key, input_string_up_int, SHA256).hexdigest()
        )
        eap_k_nr_up_int = bytes.fromhex(
            HMAC.new(eap_input_key, input_string_up_int, SHA256).hexdigest()
        )

        self.up_context.k_nr_up_int = k_nr_up_int[16:32]
        self.up_context.eap_k_nr_up_int = eap_k_nr_up_int[16:32]

        # Show generated keys for debug
        logger.debug(f"RRC INT     : {binascii.hexlify(self.rrc_context.k_nr_rrc_int)}")
        logger.debug(f"RRC ENC     : {binascii.hexlify(self.rrc_context.k_nr_rrc_enc)}")
        logger.debug(
            f"EAP RRC INT : {binascii.hexlify(self.rrc_context.eap_k_nr_rrc_int)}"
        )
        logger.debug(
            f"EAP RRC ENC : {binascii.hexlify(self.rrc_context.eap_k_nr_rrc_enc)}"
        )
        logger.debug(f"UP INT      : {binascii.hexlify(self.up_context.k_nr_up_int)}")
        logger.debug(f"UP ENC      : {binascii.hexlify(self.up_context.k_nr_up_enc)}")
        logger.debug(
            f"EAP UP INT  : {binascii.hexlify(self.up_context.eap_k_nr_up_int)}"
        )
        logger.debug(
            f"EAP UP ENC  : {binascii.hexlify(self.up_context.eap_k_nr_up_enc)}"
        )

    # We do not support Next Hop keys (and next hop chaining count)
    # they NH is used to have security during hand-overs.
    # Prevents to expose the K_AMF long-term key.
