"""Integration test: hybrid X25519 + ML-KEM-768 handshake."""

from core.crypto.hybrid_proxy import HybridClient, HybridProxy
from infra.logger import get_logger

logger = get_logger("test_hybrid")


def _handshake(proxy, client, tamper_x25519=False):
    nonce = client.initiate_session()
    hs = proxy.run_handshake(nonce)
    proxy_x = hs["x25519_public_key"]
    if tamper_x25519:                       # attacker swaps the proxy's X25519 key
        proxy_x = HybridProxy().run_handshake(nonce)["x25519_public_key"]
    ct, client_x = client.encapsulate(hs["kem_public_key"], proxy_x)
    sig = proxy.decapsulate(ct, client_x)["signature"]
    return client.verify_and_derive(sig)


def test_hybrid_handshake():
    proxy = HybridProxy()
    client = HybridClient(proxy.dsa_public_key)
    key = _handshake(proxy, client)
    assert key == bytes(proxy.session_key), "session keys differ"
    n, c = client.encrypt_command("SET_TEMP:22")
    assert proxy.decrypt_command(n, c) == b"SET_TEMP:22"
    try:
        proxy.decrypt_command(n, c)
        raise AssertionError("replay was accepted")
    except ValueError:
        pass
    n, c = proxy.encrypt_response(b"ACK:22")
    assert client.decrypt_response(n, c) == "ACK:22"
    logger.info("Hybrid handshake, command, response and replay rejection: OK")

    proxy2 = HybridProxy()
    client2 = HybridClient(proxy2.dsa_public_key)
    try:
        _handshake(proxy2, client2, tamper_x25519=True)
        raise AssertionError("substituted X25519 key was accepted")
    except ValueError:
        logger.info("Substituted X25519 key rejected by ML-DSA signature: OK")

    proxy.end_session()
    assert proxy.session_key is None
    logger.info("=== HYBRID HANDSHAKE ALL PASSED ===")


if __name__ == "__main__":
    test_hybrid_handshake()
