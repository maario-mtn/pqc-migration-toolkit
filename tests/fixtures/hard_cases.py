from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519

# Keys rebuilt from stored data
x25519.X25519PrivateKey.from_private_bytes(data)  # expect: X25519 key-establishment
ed25519.Ed25519PrivateKey.from_private_bytes(data)  # expect: Ed25519 signature
ec.derive_private_key(number, ec.SECP256R1())  # expect: EC unknown

# The function is called through a variable
make_key = rsa.generate_private_key
make_key(65537, 2048)  # expect: RSA unknown

# The function is looked up while the program runs
getattr(rsa, "generate_private_key")(65537, 2048)  # expect: RSA unknown


# Here rsa is a parameter, not the library, so nothing is expected
def use_own_module(rsa):
    return rsa.generate_private_key()


# Everything is imported without naming it
from cryptography.hazmat.primitives.asymmetric.rsa import *

generate_private_key(65537, 2048)  # expect: RSA unknown

# The algorithm is a text argument
import hashlib

hashlib.new("md5")  # expect: MD5 hash