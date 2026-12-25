"""Offline RSA reconstruction from one already identified factor of one's own session modulus.
Requires Python >=3.8 and cryptography. Does not search dumps or generate a new key.
Input: public PEM of the session, binary candidate prime in the selected byte order.
Keep all inputs/output in a private, access-controlled offline folder.
"""
import argparse
import math
import os
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--public", required=True, type=Path)
    ap.add_argument("--factor", required=True, type=Path)
    ap.add_argument("--byteorder", choices=["little", "big"], default="little")
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    pub = serialization.load_pem_public_key(a.public.read_bytes())
    if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size != 2048:
        raise SystemExit("Expected session RSA-2048 public key.")
    numbers = pub.public_numbers()
    n, e = numbers.n, numbers.e
    raw = a.factor.read_bytes()
    if len(raw) != 128:
        raise SystemExit("Expected a 128-byte candidate factor.")
    p = int.from_bytes(raw, a.byteorder)
    if p <= 1 or p >= n or n % p:
        raise SystemExit("Candidate is not a proper factor of the supplied modulus.")
    q = n // p
    if p == q or p.bit_length() != 1024 or q.bit_length() != 1024:
        raise SystemExit("Unexpected RSA factor sizes.")
    lam = (p-1)*(q-1)//math.gcd(p-1,q-1)
    d = pow(e,-1,lam)
    private = rsa.RSAPrivateNumbers(p,q,d,d%(p-1),d%(q-1),pow(q,-1,p),numbers).private_key()
    probe = b"offline RSA verification"
    if private.decrypt(pub.encrypt(probe,padding.PKCS1v15()),padding.PKCS1v15()) != probe:
        raise SystemExit("RSA verification failed.")
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    # Never overwrite another file; permissions on Windows must be managed on the containing folder.
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(pem)
    print("RSA self-test passed. Private output created; never publish it.")

if __name__ == "__main__":
    main()
