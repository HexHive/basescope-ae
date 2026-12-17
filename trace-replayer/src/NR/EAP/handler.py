from context.nrue import NRContext


eap_handlers = [
    ''
]

def handle_eap():
    pass

# This contains the identity response!
# From RFC 5448:
# Response contains the Network Access Identifier
# which usually is the SUCI or GUTI (can also be SUPI)

# EAP-AKA' MUST use the leading character "6" (ASCII 36
# hexadecimal) instead of "0" for IMSI-based permanent usernames
def handle_eap_identity_response():
    pass

# This includes the RES and MAC which must be verified
# - RES = XRES?
# - AT_MAC = MAC2 (self-computed)
def handle_eap_authentication_response():
    pass

# 
def handle_eap_notification():
    pass

