from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from my_company import rsa

# rsa.generate_private_key() in a comment
text = "rsa.generate_private_key()"

key = AESGCM.generate_key(bit_length=256)
digest = hashes.Hash(hashes.SHA256())
own_key = rsa.generate_private_key()