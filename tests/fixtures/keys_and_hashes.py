import hashlib

from cryptography.hazmat.primitives import hashes, serialization

private_key = serialization.load_pem_private_key(data, password=None)  # expect: Unknown unknown
public_key = serialization.load_pem_public_key(data)  # expect: Unknown unknown

old_digest = hashlib.md5(data)  # expect: MD5 hash
other_digest = hashes.Hash(hashes.SHA1())  # expect: SHA-1 hash
good_digest = hashlib.sha256(data)