"""
User Plane Context
"""


class UPContext:

    # UPF Security Keys
    k_nr_up_enc: bytes  # Encryption Key for UP (UP = User Plane)
    k_nr_up_int: bytes  # Integrity Key for UP

    # EAP derived keys
    eap_k_nr_up_int: bytes
    eap_k_nr_up_enc: bytes

    def __init__(
        self,
        k_nr_up_enc: bytes = b"",
        k_nr_up_int: bytes = b"",
        eap_k_nr_up_enc: bytes = b"",
        eap_k_nr_up_int: bytes = b"",
    ):
        self.k_nr_up_enc = k_nr_up_enc
        self.k_nr_up_int = k_nr_up_int
        self.eap_k_nr_up_enc = eap_k_nr_up_enc
        self.eap_k_nr_up_int = eap_k_nr_up_int

    def copy(self):
        new_ctx = UPContext()
        new_ctx.k_nr_up_enc = self.k_nr_up_enc
        new_ctx.k_nr_up_int = self.k_nr_up_int
        new_ctx.eap_k_nr_up_int = self.eap_k_nr_up_int
        new_ctx.eap_k_nr_up_enc = self.eap_k_nr_up_enc

        return new_ctx
