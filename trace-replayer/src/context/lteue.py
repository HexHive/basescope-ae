from context.lte.nas.mm import NASContext
from context.lte.rrc.main import RRCContext
from config.lte_trace_cfg import LTEJmpTraceConfig
from config.log_cfg import logger
import binascii

from CryptoMobile.Milenage import Milenage
from Crypto.Hash import HMAC, SHA256
from context.ue import Context


class LTEContext(Context):
    rrc_context: RRCContext
    nas_context: NASContext

    def __init__(
        self,
        opc: str = "",
        ki: str = "",
        rand: str = "00112233445566778899AABBCCDDEEFF",
        autn_seq_xor_ak: str = "001122334455",
        autn_amf: str = "0011",
        autn_mac: str = "0011223344556677",
        preferred_int_algo: int = 0,
        preferred_ciph_algo: int = 0,
        mme_code: int = 1,
        mme_group_id: int = 1,
        imei: str = "",
        imeisv: str = "",
        imsi: str = "",
        mcc: str = "001",
        mnc: str = "01",
        tac: int = 1,
        cell_id: str = "0000000000000000000000000001", # 28 bits
        tmsi: int = 1,
    ):
        # Initialize the context.nrue with sub-contexts for RRC and NAS layers.
        self.rrc_context = RRCContext(
            mcc=mcc,
            mnc=mnc,
            tac=tac,
            lte_cell_identity=cell_id,
            uac_barring_info=0,
            cell_group_id=0,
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
            preferred_int_algo=preferred_int_algo,
            preferred_ciph_algo=preferred_ciph_algo,
            mme_code=mme_code,
            mme_group_id=mme_group_id,
            imei=imei,
            imeisv=imeisv,
            imsi=imsi,
            tmsi=tmsi,
        )

        # Generate the NAS context keys
        # We have RAND and AUTN at our disposal
        # Check for copy constructor
        if ki != "":
            self.generate_nas_context_keys()

    @staticmethod
    def from_config(config: LTEJmpTraceConfig):
        # Call the main constructor with the parameters from the config
        return LTEContext(
            ki=config.ue_crypto.ki,
            opc=config.ue_crypto.opc,
            rand=config.ue_crypto.nas["rand"],
            autn_seq_xor_ak=config.ue_crypto.nas["autn"]["autn_seq_xor_ak"],
            autn_amf=config.ue_crypto.nas["autn"]["autn_amf"],
            autn_mac=config.ue_crypto.nas["autn"]["autn_mac"],
            preferred_int_algo=config.ue_crypto.nas["preferred_int_algo"],
            preferred_ciph_algo=config.ue_crypto.nas["preferred_ciph_algo"],
            mme_code=config.guti_fmt.mme_code,
            mme_group_id=config.guti_fmt.mme_group_id,
            imei=config.me.imei,
            imeisv=config.me.imeisv,
            imsi=config.usim.imsi,
            mcc=config.core.mcc,
            mnc=config.core.mnc,
            tac=config.core.tac,
            cell_id=config.core.cell_id,
            tmsi=config.me.tmsi,
        )

    def copy(self) -> "LTEContext":
        # Create a new context with the same parameters
        new_ctx = LTEContext()

        # (1) [NAS] Copy field by field
        new_ctx.nas_context = self.nas_context.copy()
        # (2) [RRC] Copy field by field
        new_ctx.rrc_context = self.rrc_context.copy()

        return new_ctx

    def show_cryptographic_context(self):
        logger.debug("===== CRYPTOGRAPHIC CONTEXT =====")

        logger.debug(f"RAND       : {binascii.hexlify(self.nas_context.rand)}")
        logger.debug(
            f"AUTN       : {binascii.hexlify(
                self.nas_context.autn_seq_xor_ak
                + self.nas_context.autn_amf
                + self.nas_context.autn_mac
            )}"
        )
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
        logger.debug(f"CK     (f3): {binascii.hexlify(self.nas_context.ck)}")
        logger.debug(f"IK     (f4): {binascii.hexlify(self.nas_context.ik)}")
        logger.debug(f"AK     (f5): {binascii.hexlify(self.nas_context.ak)}")

        # Derived Keys in the core
        logger.debug(f"K_ASME     : {binascii.hexlify(self.nas_context.k_asme)}")

    def generate_nas_context_keys(self):
        # Generate all the keys from the root key (K)
        # For more reference, see the 5G verison, which is very similar
        mil = Milenage(None)
        mil.set_opc(self.nas_context.opc)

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

        # Generate the "root" for the NAS keys
        self.generate_k_asme()

    # === AUTHENTICATION REQUEST ===
    # Input is concatenation of things specified in TS 33.220 (clause B.2.ff)
    # Function for computation: derived key = HMAC-SHA-256 ( Key , S )
    def generate_k_asme(self):
        sqn_xor_ak: bytes = self.nas_context.autn_seq_xor_ak
        ik: bytes = self.nas_context.ik
        ck: bytes = self.nas_context.ck

        # String containing the numbers -> Convert to octet string
        mcc = self.rrc_context.static.mcc

        # If it is len 2, then extend by prepending a 0
        mnc = self.rrc_context.static.mnc

        # Standard says that we fill MNC[2] with F if it is not there :)
        # TS 24.008 10.5.1.3
        # | 8 ........... 1 |
        # | MCC[2] | MCC[1] | OCTET 1
        # | MNC[3] or F | MCC[3] | OCTET 2
        # | MNC[2] | MNC[1] | OCTET 3

        # Convert from 1-indexed in spec to 0-indexed in Python
        octet1 = bytes([int(mcc[1]) << 4 | int(mcc[0])])
        octet2 = bytes([int(mnc[2]) << 4 if len(mnc) > 2 else 0xF << 4 | int(mcc[2])])
        octet3 = bytes([int(mnc[1]) << 4 | int(mnc[0])])

        snid = octet1 + octet2 + octet3

        # K_AUSF
        # IN: SNN || SQN^AK
        # KEY: CK || IK
        input_string = (
            b"\x10"
            + snid
            + len(snid).to_bytes(2, byteorder="big")
            + sqn_xor_ak
            + len(sqn_xor_ak).to_bytes(2, byteorder="big")
        )
        input_key = ck + ik
        
        # 256 bit long key, so no trunctaion necessary
        k_asme = bytes.fromhex(HMAC.new(input_key, input_string, SHA256).hexdigest())
        self.nas_context.k_asme = k_asme

    # Assume that the function is called ONLY once the
    # algorithms are set, otherwise the generated keys
    # will be incorrect.
    #
    #  == Encryption/Decryption and Integrity Protection ==
    #  > Same as for 5G, LTE has 3 of them:
    #
    # 0 = Null Cipher
    # 1 = SNOW3G
    # 2 = AES
    # 3 = ZUC
    #
    # Derivation in 33.401 (A.7 Algorithm key derivation functions)
    #
    # - For the derivation of integrity and ciphering keys used between
    # the UE and eNB, the input key shall be the 256-bit K_eNB.
    # - For the derivation of integrity and ciphering keys used between
    # the UE and AMF, the input key shall be the 256-bit K_AMF.
    def derive_lte_nas_keys(self):

        # K_NAS_ENC_ALG has identity 0x01
        k_nas_enc_alg = 0x01
        # K_NAS_INT_ALG has identity 0x02
        k_nas_int_alg = 0x02

        # Start with NAS encryption
        if self.nas_context.selected_security_ciph_algo == 0:
            logger.debug("No ciphering!")
        else:
            input_string = (
                b"\x15"
                + k_nas_enc_alg.to_bytes(1, byteorder="big")
                + b"\x00\x01"
                + self.nas_context.selected_security_ciph_algo.to_bytes(
                    1, byteorder="big"
                )
                + b"\x00\x01"
            )
            logger.debug(f"NAS Key Input String: {binascii.hexlify(input_string)}")

            # We can only use the K_AMF key, *after* the auth_req
            input_key = self.nas_context.k_asme

            # The hash is not the output, but the 16 LSBs of the output
            k_nas_enc = bytes.fromhex(
                HMAC.new(input_key, input_string, SHA256).hexdigest()
            )
            self.nas_context.k_nas_enc = k_nas_enc[16:32]

            logger.debug(f"NAS_ENC     :{binascii.hexlify(self.nas_context.k_nas_enc)}")

        if self.nas_context.selected_security_int_algo == 0:
            pass
            logger.debug("No integrity protection!")
        else:
            # Now do the same for NAS integrity
            input_string = (
                b"\x15"
                + k_nas_int_alg.to_bytes(1, byteorder="big")
                + b"\x00\x01"
                + self.nas_context.selected_security_int_algo.to_bytes(
                    1, byteorder="big"
                )
                + b"\x00\x01"
            )

            input_key = self.nas_context.k_asme

            k_nas_int = bytes.fromhex(
                HMAC.new(input_key, input_string, SHA256).hexdigest()
            )
            self.nas_context.k_nas_int = k_nas_int[16:32]

            # Show the keys (dynamically generated)
            logger.debug(f"NAS_INT     : {binascii.hexlify(self.nas_context.k_nas_int)}")

        return