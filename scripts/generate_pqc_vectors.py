#!/usr/bin/env python3
"""Generate verified cross-language CampfireCrypto v1 test vectors.

Writes ``tests/vectors/pqc_v1_vectors.json`` with hex-encoded artifacts so
``campfire-client`` (Godot/C++ GDExtension) GUT/gdUnit4 tests can directly
decapsulate, verify signatures, decrypt AES-256-GCM messages, and check
HKDF-SHA384 / Argon2id derivations against Python-generated PQ outputs.
"""

from __future__ import annotations

import json
from pathlib import Path

from campfire_server.pqc import (
    ARGON2_HASH_LEN,
    ARGON2_MEMORY_KIB,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    AUTH_SECRET_INFO,
    HYBRID_KEM_CT_LEN,
    HYBRID_KEM_PRIV_LEN,
    HYBRID_KEM_PUB_LEN,
    HYBRID_KEM_SS_LEN,
    HYBRID_SIG_LEN,
    HYBRID_SIG_PRIV_LEN,
    HYBRID_SIG_PUB_LEN,
    KEM_HKDF_SALT,
    MEK_INFO_PREFIX,
    MSG_SIG_DOMAIN,
    OBJ_KEY_INFO_PREFIX,
    PQC_SUITE_VERSION,
    VAULT_KEY_INFO,
    build_message_aad,
    decrypt_message,
    derive_mek,
    derive_object_key,
    derive_password_keys,
    encrypt_message,
    get_pqc_backend,
    kem_decapsulate,
    kem_encapsulate,
    kem_keygen,
    sig_fingerprint_sha384,
    sig_keygen,
    sig_sign,
    sig_verify,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = REPO_ROOT / "tests" / "vectors" / "pqc_v1_vectors.json"


def generate_vectors() -> dict[str, object]:
    backend = get_pqc_backend()

    # 1. Hybrid KEM (X25519 + ML-KEM-768)
    kem_kp = kem_keygen()
    kem_ct, kem_ss = kem_encapsulate(kem_kp.public_key)
    decapped_ss = kem_decapsulate(kem_kp.private_key, kem_ct, kem_kp.public_key)
    if decapped_ss != kem_ss:
        raise RuntimeError("Hybrid KEM round-trip mismatch while generating vectors")

    # 2. Hybrid Signature (Ed25519 + ML-DSA-65)
    sig_kp = sig_keygen()
    sig_message = b"Campfire Phase 0 cross-language post-quantum signature test payload"
    signature = sig_sign(sig_kp.private_key, sig_message, domain_prefix=MSG_SIG_DOMAIN)
    if not sig_verify(sig_kp.public_key, sig_message, signature, domain_prefix=MSG_SIG_DOMAIN):
        raise RuntimeError("Hybrid signature verify failed while generating vectors")
    fingerprint = sig_fingerprint_sha384(sig_kp.public_key)

    # 3. AES-256-GCM message encryption (deterministic CEK & nonce; root + reply cases)
    cek = bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    channel_id = "01950000-0000-7000-8000-000000000001"
    obj_uuid = "01950000-0000-7000-8000-0000000000aa"
    author_id = "01950000-0000-7000-8000-0000000000bb"
    reply_to_id = "01950000-0000-7000-8000-000000000099"
    epoch = 1
    nonce = bytes.fromhex("a1b2c3d4e5f60718293a4b5c")
    plaintext = b"Meet at The Green Dragon campfire table! \xf0\x9f\x94\xa5"

    enc_root = encrypt_message(
        cek=cek,
        channel_id=channel_id,
        obj_uuid=obj_uuid,
        author_id=author_id,
        epoch=epoch,
        plaintext=plaintext,
        reply_to_id=None,
        nonce=nonce,
    )
    k_obj = derive_object_key(cek, nonce, obj_uuid)
    assert enc_root.aad == build_message_aad(channel_id, obj_uuid, author_id, epoch, None)
    assert (
        decrypt_message(
            cek=cek,
            channel_id=channel_id,
            obj_uuid=obj_uuid,
            author_id=author_id,
            epoch=epoch,
            nonce=nonce,
            ciphertext=enc_root.ciphertext,
            reply_to_id=None,
        )
        == plaintext
    )

    nonce_reply = bytes.fromhex("5c4b3a291807f6e5d4c3b2a1")
    enc_reply = encrypt_message(
        cek=cek,
        channel_id=channel_id,
        obj_uuid="01950000-0000-7000-8000-0000000000ac",
        author_id=author_id,
        epoch=2,
        plaintext=b"On my way!",
        reply_to_id=reply_to_id,
        nonce=nonce_reply,
    )
    k_obj_reply = derive_object_key(cek, nonce_reply, "01950000-0000-7000-8000-0000000000ac")

    # 4. Media Epoch Key (MEK)
    mek_epoch_1 = derive_mek(cek, channel_id, 1)
    mek_epoch_2 = derive_mek(cek, channel_id, 2)

    # 5. Password & Recovery KDF (Argon2id + HKDF-SHA384)
    password_utf8 = "correct-horse-quantum-campfire-2026!"
    salt = bytes.fromhex("00112233445566778899aabbccddeeff")
    pw_keys = derive_password_keys(password_utf8.encode("utf-8"), salt)

    return {
        "schema_version": 1,
        "pqc_suite_version": PQC_SUITE_VERSION,
        "generated_with_openssl": backend.version,
        "sizes": {
            "dk_kem_pub_bytes": HYBRID_KEM_PUB_LEN,
            "dk_kem_priv_bytes": HYBRID_KEM_PRIV_LEN,
            "kem_ciphertext_bytes": HYBRID_KEM_CT_LEN,
            "shared_secret_bytes": HYBRID_KEM_SS_LEN,
            "ik_sig_pub_bytes": HYBRID_SIG_PUB_LEN,
            "ik_sig_priv_bytes": HYBRID_SIG_PRIV_LEN,
            "signature_bytes": HYBRID_SIG_LEN,
            "fingerprint_sha384_bytes": len(fingerprint),
        },
        "hybrid_kem": {
            "hkdf_salt_utf8": KEM_HKDF_SALT.decode("ascii"),
            "dk_kem_pub_hex": kem_kp.public_key.hex(),
            "dk_kem_priv_hex": kem_kp.private_key.hex(),
            "kem_ciphertext_hex": kem_ct.hex(),
            "shared_secret_hex": kem_ss.hex(),
        },
        "hybrid_sig": {
            "domain_prefix_utf8": MSG_SIG_DOMAIN.decode("ascii"),
            "ik_sig_pub_hex": sig_kp.public_key.hex(),
            "ik_sig_priv_hex": sig_kp.private_key.hex(),
            "message_utf8": sig_message.decode("utf-8"),
            "message_hex": sig_message.hex(),
            "signature_hex": signature.hex(),
            "fingerprint_sha384_hex": fingerprint.hex(),
        },
        "aead_message": {
            "obj_key_info_prefix_utf8": OBJ_KEY_INFO_PREFIX.decode("ascii"),
            "cek_hex": cek.hex(),
            "root_message": {
                "channel_id": channel_id,
                "obj_uuid": obj_uuid,
                "author_id": author_id,
                "epoch": epoch,
                "reply_to_id": None,
                "nonce_hex": nonce.hex(),
                "k_obj_hex": k_obj.hex(),
                "aad_utf8": enc_root.aad.decode("utf-8"),
                "aad_hex": enc_root.aad.hex(),
                "plaintext_utf8": plaintext.decode("utf-8"),
                "plaintext_hex": plaintext.hex(),
                "ciphertext_with_tag_hex": enc_root.ciphertext.hex(),
            },
            "reply_message": {
                "channel_id": channel_id,
                "obj_uuid": "01950000-0000-7000-8000-0000000000ac",
                "author_id": author_id,
                "epoch": 2,
                "reply_to_id": reply_to_id,
                "nonce_hex": nonce_reply.hex(),
                "k_obj_hex": k_obj_reply.hex(),
                "aad_utf8": enc_reply.aad.decode("utf-8"),
                "aad_hex": enc_reply.aad.hex(),
                "plaintext_utf8": "On my way!",
                "plaintext_hex": b"On my way!".hex(),
                "ciphertext_with_tag_hex": enc_reply.ciphertext.hex(),
            },
        },
        "mek": {
            "info_prefix_utf8": MEK_INFO_PREFIX.decode("ascii"),
            "cek_hex": cek.hex(),
            "channel_id": channel_id,
            "cases": [
                {"epoch": 1, "mek_hex": mek_epoch_1.hex()},
                {"epoch": 2, "mek_hex": mek_epoch_2.hex()},
            ],
        },
        "password_kdf": {
            "password_utf8": password_utf8,
            "salt_hex": salt.hex(),
            "argon2id_params": {
                "memory_kib": ARGON2_MEMORY_KIB,
                "time_cost": ARGON2_TIME_COST,
                "parallelism": ARGON2_PARALLELISM,
                "hash_len": ARGON2_HASH_LEN,
            },
            "auth_info_utf8": AUTH_SECRET_INFO.decode("ascii"),
            "vault_info_utf8": VAULT_KEY_INFO.decode("ascii"),
            "master_hex": pw_keys.master.hex(),
            "auth_secret_hex": pw_keys.auth_secret.hex(),
            "vault_key_hex": pw_keys.vault_key.hex(),
        },
    }


def main() -> None:
    vectors = generate_vectors()
    DEFAULT_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    DEFAULT_OUTPUT.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote verified CampfireCrypto v1 vectors to {DEFAULT_OUTPUT}")


if __name__ == "__main__":
    main()
