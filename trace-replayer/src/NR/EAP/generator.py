from context.nrue import NRContext

# Some explanations on how to build messages
# - There are attributes, which can be set with: [AttributeID | Attirbute Length | Attribute Value]
# - The relevant atributes for generations:
#   - Client Error Code
#   - MAC -> AT_MAC (session key is used to generate this)
#   - KDF -> AT_KDF_INPUT (must be 1)
#   - KDF Input (Serving Network Name (SNN)) -> AT_KDF_INPUT (must match snn from USIM)
#   - AUTN -> AT_AUTN
#   - RAND -> AT_RAND
# - We might receive:
#   - RES -> AT_RES (Challenge response)
#   - MAC -> AT_MAC (signature)
#   - KDF
#   - Client Error Code
#   - AUTS

# identity request thigns we can generate
# c.f. page 250 F.2 of TS 33.501
# REQUEST
# EAP-Request/Identity
# EAP-Request/AKA-Identity
# AT_PERMANENT_REQ
# EAP-Request/AKA-Identity
# AT_FULLAUTH_REQ
# EAP-Request/AKA-Identity
# AT_ANY_ID_REQ
# 5G UE RESPONSE
# EAP-Response/Identity SUCI1)
# EAP-Response/AKA-Client-Error with
# the error code "unable to process
# packet" 2)
# EAP-Response/AKA-Identity
# AT_IDENTITY=SUCI 3)
# EAP-Response/AKA-Identity
# AT_IDENTITY=fast re-auth identity OR
# AT_IDENTITY=SUCI 4)

def gen_eap_identity_request(ue: NRContext):
    pass

def gen_eap_authentication_request(ue: NRContext):
    pass

def gen_eap_authentication_success(ue: NRContext):
    pass

def gen_eap_authentication_failure(ue: NRContext):
    pass

# High-level container for negative messages
def gen_eap_notification(ue: NRContext):
    pass

def gen_mac_eap_prime(ue: NRContext, eap_msg):
    # Use K_aut for signing the message
    # HMAC-SHA-256 is used for mac computation
    # where the result is truncated to 16 bytes
    # to maintain compatibility with the EAP-AKA

    # The signature is taken over a message that has
    # the mac zeroed out.

    pass