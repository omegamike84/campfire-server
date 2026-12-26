#!/usr/bin/env python3
"""Generate verified cross-language CampfireCrypto v1 test vectors.

Writes ``tests/vectors/pqc_v1_vectors.json`` with hex-encoded artifacts so
``campfire-client`` (Godot/C++ GDExtension) GUT/gdUnit4 tests can directly
decapsulate, verify signatures, decrypt AES-256-GCM messages, and check
HKDF-SHA384 / Argon2id derivations against Python-generated PQ outputs.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from campfire_server.pqc import (
    ARGON2_HASH_LEN,
    ARGON2_MEMORY_KIB,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    AUTH_SECRET_INFO,
    CEK_ENVELOPE_AAD_PREFIX,
    CEK_ENVELOPE_SIG_DOMAIN,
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
    RECOVERY_AUTH_INFO,
    RECOVERY_RESET_SIG_DOMAIN,
    RECOVERY_VAULT_INFO,
    VAULT_KEY_INFO,
    aead_decrypt,
    aead_encrypt,
    build_cek_envelope_aad,
    build_message_aad,
    build_recovery_reset_message,
    decrypt_message,
    derive_mek,
    derive_object_key,
    derive_password_keys,
    derive_recovery_keys,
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


def _build_recovery_kdf_vector() -> dict[str, object]:
    recovery_key_utf8 = (
        "amber birch cedar drift ember flint grove haven "
        "inlet juniper kettle lantern moss north oak pine "
        "quartz ridge spruce trail umber valley willow yoke"
    )
    recovery_salt = bytes.fromhex("ffeeddccbbaa99887766554433221100")
    rec_keys = derive_recovery_keys(recovery_key_utf8.encode("utf-8"), recovery_salt)
    return {
        "recovery_key_utf8": recovery_key_utf8,
        "salt_hex": recovery_salt.hex(),
        "argon2id_params": {
            "memory_kib": ARGON2_MEMORY_KIB,
            "time_cost": ARGON2_TIME_COST,
            "parallelism": ARGON2_PARALLELISM,
            "hash_len": ARGON2_HASH_LEN,
        },
        "recovery_auth_info_utf8": RECOVERY_AUTH_INFO.decode("ascii"),
        "recovery_vault_info_utf8": RECOVERY_VAULT_INFO.decode("ascii"),
        "recovery_reset_sig_domain_utf8": RECOVERY_RESET_SIG_DOMAIN.decode("ascii"),
        "master_hex": rec_keys.master.hex(),
        "recovery_auth_secret_hex": rec_keys.recovery_auth_secret.hex(),
        "recovery_vault_key_hex": rec_keys.recovery_vault_key.hex(),
        "reset_challenge_sample": {
            "challenge_id": "01950000-0000-7000-8000-0000000000cc",
            "challenge_nonce_b64": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
            "new_auth_salt_b64": "AAECAwQFBgcICQoLDA0ODw==",
            "new_auth_secret_b64": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=",
            "message_utf8": build_recovery_reset_message(
                "01950000-0000-7000-8000-0000000000cc",
                "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
                "AAECAwQFBgcICQoLDA0ODw==",
                "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=",
            ).decode("utf-8"),
        },
    }


def _build_cek_envelope_vector(
    *,
    cek: bytes,
    channel_id: str,
    dk_kem_pub: bytes,
    dk_kem_priv: bytes,
    kem_ct: bytes,
    shared_secret: bytes,
    ik_sig_pub: bytes,
    ik_sig_priv: bytes,
) -> dict[str, object]:
    if kem_decapsulate(dk_kem_priv, kem_ct, dk_kem_pub) != shared_secret:
        raise RuntimeError("Hybrid KEM shared secret mismatch while building cek_envelope vector")

    epoch = 1
    sender_device_id = "01950000-0000-7000-8000-0000000000d1"
    recipient_device_id = "01950000-0000-7000-8000-0000000000d2"
    wrap_nonce = bytes.fromhex("102030405060708090a0b0c0")

    aad = build_cek_envelope_aad(channel_id, epoch, sender_device_id, recipient_device_id)
    wrapped_ct = aead_encrypt(shared_secret, wrap_nonce, cek, aad)
    wrapped_cek = wrap_nonce + wrapped_ct
    if aead_decrypt(shared_secret, wrap_nonce, wrapped_ct, aad) != cek:
        raise RuntimeError("CEK envelope AEAD round-trip mismatch")

    sig_payload = aad + b"|" + kem_ct + wrapped_cek
    sender_sig = sig_sign(ik_sig_priv, sig_payload, domain_prefix=CEK_ENVELOPE_SIG_DOMAIN)
    if not sig_verify(ik_sig_pub, sig_payload, sender_sig, domain_prefix=CEK_ENVELOPE_SIG_DOMAIN):
        raise RuntimeError("CEK envelope signature verification failed")

    return {
        "aad_prefix_utf8": CEK_ENVELOPE_AAD_PREFIX.decode("ascii"),
        "sig_domain_prefix_utf8": CEK_ENVELOPE_SIG_DOMAIN.decode("ascii"),
        "channel_id": channel_id,
        "epoch": epoch,
        "sender_device_id": sender_device_id,
        "recipient_device_id": recipient_device_id,
        "cek_hex": cek.hex(),
        "kem_ciphertext_hex": kem_ct.hex(),
        "shared_secret_hex": shared_secret.hex(),
        "wrap_nonce_hex": wrap_nonce.hex(),
        "aad_utf8": aad.decode("utf-8"),
        "aad_hex": aad.hex(),
        "wrapped_cek_hex": wrapped_cek.hex(),
        "sender_sig_hex": sender_sig.hex(),
    }


def generate_vectors(*, existing: dict[str, object] | None = None) -> dict[str, object]:
    if existing is not None:
        vectors = dict(existing)
        kem = vectors["hybrid_kem"]
        sig = vectors["hybrid_sig"]
        aead_sec = vectors["aead_message"]
        assert isinstance(kem, dict) and isinstance(sig, dict) and isinstance(aead_sec, dict)
        vectors["recovery_kdf"] = _build_recovery_kdf_vector()
        vectors["cek_envelope"] = _build_cek_envelope_vector(
            cek=bytes.fromhex(aead_sec["cek_hex"]),
            channel_id=aead_sec["root_message"]["channel_id"],
            dk_kem_pub=bytes.fromhex(kem["dk_kem_pub_hex"]),
            dk_kem_priv=bytes.fromhex(kem["dk_kem_priv_hex"]),
            kem_ct=bytes.fromhex(kem["kem_ciphertext_hex"]),
            shared_secret=bytes.fromhex(kem["shared_secret_hex"]),
            ik_sig_pub=bytes.fromhex(sig["ik_sig_pub_hex"]),
            ik_sig_priv=bytes.fromhex(sig["ik_sig_priv_hex"]),
        )
        return vectors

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
        "recovery_kdf": _build_recovery_kdf_vector(),
        "cek_envelope": _build_cek_envelope_vector(
            cek=cek,
            channel_id=channel_id,
            dk_kem_pub=kem_kp.public_key,
            dk_kem_priv=kem_kp.private_key,
            kem_ct=kem_ct,
            shared_secret=kem_ss,
            ik_sig_pub=sig_kp.public_key,
            ik_sig_priv=sig_kp.private_key,
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate or extend CampfireCrypto v1 vectors")
    parser.add_argument(
        "--full-regen",
        action="store_true",
        help="Regenerate fresh random KEM/Sig keypairs instead of preserving existing vectors",
    )
    args = parser.parse_args()

    existing: dict[str, object] | None = None
    if not args.full_regen and DEFAULT_OUTPUT.exists():
        existing = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))

    vectors = generate_vectors(existing=existing)
    DEFAULT_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    DEFAULT_OUTPUT.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote verified CampfireCrypto v1 vectors to {DEFAULT_OUTPUT}")


if __name__ == "__main__":
    main()
