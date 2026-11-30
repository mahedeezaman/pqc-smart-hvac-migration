"""
Hybrid X25519 + ML-KEM-768 handshake. Same structure as PQCProxy.
  Step 2: proxy sends ML-KEM-768 pk + ephemeral X25519 pk
  Step 3: client sends ML-KEM ciphertext + its ephemeral X25519 pk
  Step 5: proxy ML-DSA-65-signs the full transcript (so both X25519 keys and the
          ciphertext are authenticated to the client)
  Key   : HKDF-SHA256( ikm = ss_mlkem || ss_x25519,
                       salt = SHA256(transcript),
                       info = HYBRID_INFO )   -> 32-byte AES-256-GCM key
"""
import os, hashlib
import oqs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from infra.config import NONCE_SIZE, PRIMARY_KEM, PRIMARY_SIG

HYBRID_INFO = b"HVAC-PQC-Proxy-HYBRID-X25519-MLKEM768-AES256GCM-v1"

def _raw(pub): return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
def _zero(ba):
    if ba is not None:
        for i in range(len(ba)): ba[i] = 0

def _transcript(nonce, kem_pk, proxy_x, ct, client_x):
    return nonce + kem_pk + proxy_x + ct + client_x

def _derive(ss_pq, ss_x, transcript):
    return HKDF(algorithm=SHA256(), length=32,
                salt=hashlib.sha256(transcript).digest(), info=HYBRID_INFO).derive(ss_pq + ss_x)


class HybridProxy:
    def __init__(self, kem_alg=PRIMARY_KEM, sig_alg=PRIMARY_SIG):
        self.kem_alg, self.sig_alg = kem_alg, sig_alg
        with oqs.Signature(sig_alg) as s:
            self.dsa_public_key = s.generate_keypair()
            self.dsa_private_key = s.export_secret_key()
        self.session_key = None
        self.session_nonce_registry = set()

    def run_handshake(self, client_nonce):
        self._kem = oqs.KeyEncapsulation(self.kem_alg)
        self._kem_pk = self._kem.generate_keypair()
        self._x_priv = X25519PrivateKey.generate()
        self._x_pub = _raw(self._x_priv.public_key())
        self._nonce = client_nonce
        return {"kem_public_key": self._kem_pk, "x25519_public_key": self._x_pub}

    def decapsulate(self, ciphertext, client_x_pub):
        ss_pq = self._kem.decap_secret(ciphertext)
        ss_x = self._x_priv.exchange(X25519PublicKey.from_public_bytes(client_x_pub))
        tr = _transcript(self._nonce, self._kem_pk, self._x_pub, ciphertext, client_x_pub)
        with oqs.Signature(self.sig_alg, self.dsa_private_key) as s:
            sig = s.sign(tr)
        self.session_key = bytearray(_derive(ss_pq, ss_x, tr))
        self.session_nonce_registry = set()
        return {"signature": sig}

    def decrypt_command(self, nonce, ct):
        if self.session_key is None: raise RuntimeError("No session established.")
        if nonce in self.session_nonce_registry: raise ValueError("Replay detected.")
        self.session_nonce_registry.add(nonce)
        return AESGCM(bytes(self.session_key)).decrypt(nonce, ct, None)

    def encrypt_response(self, pt):
        n = os.urandom(NONCE_SIZE)
        return n, AESGCM(bytes(self.session_key)).encrypt(n, pt, None)

    def end_session(self):
        _zero(self.session_key)
        self.session_key = None
        self._kem = None; self._x_priv = None
        self.session_nonce_registry = set()


class HybridClient:
    def __init__(self, proxy_dsa_public_key, kem_alg=PRIMARY_KEM, sig_alg=PRIMARY_SIG):
        self.proxy_dsa_public_key, self.kem_alg, self.sig_alg = proxy_dsa_public_key, kem_alg, sig_alg
        self.session_key = None

    def initiate_session(self):
        self._nonce = os.urandom(32)
        return self._nonce

    def encapsulate(self, kem_pk, proxy_x_pub):
        with oqs.KeyEncapsulation(self.kem_alg) as k:
            ct, ss_pq = k.encap_secret(kem_pk)
        x_priv = X25519PrivateKey.generate()
        client_x = _raw(x_priv.public_key())
        ss_x = x_priv.exchange(X25519PublicKey.from_public_bytes(proxy_x_pub))
        self._ss_pq, self._ss_x = ss_pq, ss_x
        self._tr = _transcript(self._nonce, kem_pk, proxy_x_pub, ct, client_x)
        return ct, client_x

    def verify_and_derive(self, signature):
        with oqs.Signature(self.sig_alg) as v:
            if not v.verify(self._tr, signature, self.proxy_dsa_public_key):
                raise ValueError("ML-DSA verification FAILED. Possible MITM.")
        self.session_key = bytearray(_derive(self._ss_pq, self._ss_x, self._tr))
        return bytes(self.session_key)

    def encrypt_command(self, command):
        n = os.urandom(NONCE_SIZE)
        return n, AESGCM(bytes(self.session_key)).encrypt(n, command.encode(), None)

    def decrypt_response(self, nonce, ct):
        return AESGCM(bytes(self.session_key)).decrypt(nonce, ct, None).decode()

    def end_session(self):
        _zero(self.session_key); self.session_key = None
