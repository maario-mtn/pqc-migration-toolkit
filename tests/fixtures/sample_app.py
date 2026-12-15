from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # expect: RSA unknown
signature = rsa_key.sign(
    b"message",
    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),  # expect: RSA signature
    hashes.SHA256(),
)

ec_key = ec.generate_private_key(ec.SECP256R1())  # expect: EC unknown
peer_key = ec.generate_private_key(ec.SECP256R1()).public_key()  # expect: EC unknown
shared_secret = ec_key.exchange(ec.ECDH(), peer_key)  # expect: ECDH key-establishment