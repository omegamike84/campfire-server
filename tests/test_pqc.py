"""Unit & cross-language vector tests for CampfireCrypto v1 (src/campfire_server/pqc.py)."""

from __future__ import annotations

import concurrent.futures
import json
import os
from pathlib import Path

import pytest

from campfire_server.pqc import (
    AES256GCM_KEY_LEN,
    AES256GCM_NONCE_LEN,
    AES256GCM_TAG_LEN,
    CEK_ENVELOPE_AAD_PREFIX,
    CEK_ENVELOPE_SIG_DOMAIN,
    FINGERPRINT_SHA384_LEN,
    HYBRID_KEM_CT_LEN,
    HYBRID_KEM_PRIV_LEN,
    HYBRID_KEM_PUB_LEN,
    HYBRID_KEM_SS_LEN,
    HYBRID_SIG_LEN,
    HYBRID_SIG_PRIV_LEN,
    HYBRID_SIG_PUB_LEN,
    MSG_SIG_DOMAIN,
    PQC_SUITE_VERSION,
    RECOVERY_AUTH_INFO,
    RECOVERY_RESET_SIG_DOMAIN,
    RECOVERY_VAULT_INFO,
    X25519_PUB_LEN,
    PqcDecryptionError,
    aead_decrypt,
    aead_encrypt,
    build_cek_envelope_aad,
    build_message_aad,
    build_recovery_reset_message,
    decrypt_message,
    decrypt_server_secret,
    derive_mek,
    derive_object_key,
    derive_password_keys,
    derive_recovery_keys,
    encrypt_message,
    encrypt_server_secret,
    get_pqc_backend,
    hash_auth_secret,
    kem_decapsulate,
    kem_encapsulate,
    kem_keygen,
    kem_public_from_private,
    sig_fingerprint_sha384,
    sig_keygen,
    sig_public_from_private,
    sig_sign,
    sig_verify,
    verify_auth_secret,
)

VECTORS_PATH = Path(__file__).resolve().parent / "vectors" / "pqc_v1_vectors.json"


def _flip_byte(data: bytes, index: int) -> bytes:
    buf = bytearray(data)
    buf[index] ^= 0x01
    return bytes(buf)


class TestHybridKem:
    def test_keygen_and_roundtrip(self) -> None:
        kp = kem_keygen()
        assert len(kp.public_key) == HYBRID_KEM_PUB_LEN == 1216
        assert len(kp.private_key) == HYBRID_KEM_PRIV_LEN == 2432
        assert kem_public_from_private(kp.private_key) == kp.public_key

        ct, ss_enc = kem_encapsulate(kp.public_key)
        assert len(ct) == HYBRID_KEM_CT_LEN == 1120
        assert len(ss_enc) == HYBRID_KEM_SS_LEN == 32

        ss_dec_explicit = kem_decapsulate(kp.private_key, ct, kp.public_key)
        ss_dec_derived = kem_decapsulate(kp.private_key, ct)
        assert ss_dec_explicit == ss_enc
        assert ss_dec_derived == ss_enc

    def test_tampering_x25519_or_mlkem_ciphertext_changes_shared_secret(self) -> None:
        kp = kem_keygen()
        ct, ss_enc = kem_encapsulate(kp.public_key)

        # Flip bit in X25519 ephemeral pubkey (first 32 bytes)
        ct_bad_x25519 = _flip_byte(ct, 0)
        assert kem_decapsulate(kp.private_key, ct_bad_x25519, kp.public_key) != ss_enc

        # Flip bit in ML-KEM-768 ciphertext (bytes 32..1120)
        ct_bad_mlkem = _flip_byte(ct, 40)
        assert kem_decapsulate(kp.private_key, ct_bad_mlkem, kp.public_key) != ss_enc

    def test_invalid_lengths_rejected(self) -> None:
        kp = kem_keygen()
        ct, _ = kem_encapsulate(kp.public_key)
        with pytest.raises(ValueError):
            kem_encapsulate(b"short")
        with pytest.raises(ValueError):
            kem_decapsulate(b"short", ct)
        with pytest.raises(ValueError):
            kem_decapsulate(kp.private_key, b"short")
        with pytest.raises(ValueError):
            kem_decapsulate(kp.private_key, ct, b"short")

    def test_all_zero_x25519_peer_public_key_rejected(self) -> None:
        kp = kem_keygen()
        ct, _ = kem_encapsulate(kp.public_key)

        zero_x25519_pub = b"\x00" * X25519_PUB_LEN + kp.public_key[X25519_PUB_LEN:]
        with pytest.raises(ValueError):
            kem_encapsulate(zero_x25519_pub)

        zero_x25519_ct = b"\x00" * X25519_PUB_LEN + ct[X25519_PUB_LEN:]
        with pytest.raises(ValueError):
            kem_decapsulate(kp.private_key, zero_x25519_ct, kp.public_key)

    def test_get_pqc_backend_thread_safe_singleton(self) -> None:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            backends = list(pool.map(lambda _: get_pqc_backend(), range(16)))
        assert len({id(b) for b in backends}) == 1


class TestHybridSignatures:
    def test_keygen_sign_verify_and_fingerprint(self) -> None:
        kp = sig_keygen()
        assert len(kp.public_key) == HYBRID_SIG_PUB_LEN == 1984
        assert len(kp.private_key) == HYBRID_SIG_PRIV_LEN == 4064
        assert sig_public_from_private(kp.private_key) == kp.public_key

        msg = b"hello post-quantum campfire"
        sig = sig_sign(kp.private_key, msg)
        assert len(sig) == HYBRID_SIG_LEN == 3373
        assert sig_verify(kp.public_key, msg, sig) is True

        fp = sig_fingerprint_sha384(kp.public_key)
        assert len(fp) == FINGERPRINT_SHA384_LEN == 48

    def test_both_ed25519_and_mldsa65_must_verify(self) -> None:
        kp = sig_keygen()
        msg = b"integrity check"
        sig = sig_sign(kp.private_key, msg)

        # Tamper Ed25519 signature (bytes 0..64)
        assert sig_verify(kp.public_key, msg, _flip_byte(sig, 0)) is False
        assert sig_verify(kp.public_key, msg, _flip_byte(sig, 63)) is False

        # Tamper ML-DSA-65 signature (bytes 64..3373)
        assert sig_verify(kp.public_key, msg, _flip_byte(sig, 64)) is False
        assert sig_verify(kp.public_key, msg, _flip_byte(sig, len(sig) - 1)) is False

        # Tamper message or domain prefix
        assert sig_verify(kp.public_key, b"integrity check!", sig) is False
        assert sig_verify(kp.public_key, msg, sig, domain_prefix=b"wrong-domain|") is False

        # Wrong public key or truncated inputs return False cleanly
        other_kp = sig_keygen()
        assert sig_verify(other_kp.public_key, msg, sig) is False
        assert sig_verify(b"bad", msg, sig) is False
        assert sig_verify(kp.public_key, msg, b"bad") is False


class TestAeadMessagesAndMek:
    def test_message_encrypt_decrypt_and_aad_binding(self) -> None:
        cek = os.urandom(AES256GCM_KEY_LEN)
        ch = "01950000-0000-7000-8000-000000000001"
        obj = "01950000-0000-7000-8000-000000000002"
        author = "01950000-0000-7000-8000-000000000003"
        reply = "01950000-0000-7000-8000-000000000004"
        pt = b"Zero-knowledge campfire chat payload"

        enc = encrypt_message(
            cek=cek,
            channel_id=ch,
            obj_uuid=obj,
            author_id=author,
            epoch=1,
            plaintext=pt,
            reply_to_id=reply,
        )
        assert len(enc.nonce) == AES256GCM_NONCE_LEN == 12
        assert len(enc.ciphertext) == len(pt) + AES256GCM_TAG_LEN
        assert pt not in enc.ciphertext

        assert (
            decrypt_message(
                cek=cek,
                channel_id=ch,
                obj_uuid=obj,
                author_id=author,
                epoch=1,
                nonce=enc.nonce,
                ciphertext=enc.ciphertext,
                reply_to_id=reply,
            )
            == pt
        )

        # Any AAD or ciphertext tamper MUST fail authentication
        with pytest.raises(PqcDecryptionError):
            decrypt_message(
                cek=cek,
                channel_id="01950000-0000-7000-8000-000000000099",
                obj_uuid=obj,
                author_id=author,
                epoch=1,
                nonce=enc.nonce,
                ciphertext=enc.ciphertext,
                reply_to_id=reply,
            )
        with pytest.raises(PqcDecryptionError):
            decrypt_message(
                cek=cek,
                channel_id=ch,
                obj_uuid=obj,
                author_id="01950000-0000-7000-8000-000000000099",
                epoch=1,
                nonce=enc.nonce,
                ciphertext=enc.ciphertext,
                reply_to_id=reply,
            )
        with pytest.raises(PqcDecryptionError):
            decrypt_message(
                cek=cek,
                channel_id=ch,
                obj_uuid=obj,
                author_id=author,
                epoch=2,
                nonce=enc.nonce,
                ciphertext=enc.ciphertext,
                reply_to_id=reply,
            )
        with pytest.raises(PqcDecryptionError):
            decrypt_message(
                cek=cek,
                channel_id=ch,
                obj_uuid=obj,
                author_id=author,
                epoch=1,
                nonce=enc.nonce,
                ciphertext=enc.ciphertext,
                reply_to_id=None,
            )
        with pytest.raises(PqcDecryptionError):
            decrypt_message(
                cek=cek,
                channel_id=ch,
                obj_uuid=obj,
                author_id=author,
                epoch=1,
                nonce=enc.nonce,
                ciphertext=_flip_byte(enc.ciphertext, 0),
                reply_to_id=reply,
            )

    def test_aad_rejects_separator_injection_and_invalid_epoch(self) -> None:
        with pytest.raises(ValueError):
            build_message_aad("ch|injected", "obj", "auth", 1)
        with pytest.raises(ValueError):
            build_message_aad("ch", "obj", "auth", 0)

    def test_aead_rejects_short_key_or_ciphertext(self) -> None:
        key = os.urandom(32)
        nonce = os.urandom(12)
        with pytest.raises(ValueError):
            aead_encrypt(b"16-byte-key-1234", nonce, b"nope")  # Reject AES-128
        with pytest.raises(PqcDecryptionError):
            aead_decrypt(key, nonce, b"short")

    def test_mek_domain_and_epoch_separation(self) -> None:
        cek = os.urandom(32)
        mek_a1 = derive_mek(cek, "ch-a", 1)
        mek_a2 = derive_mek(cek, "ch-a", 2)
        mek_b1 = derive_mek(cek, "ch-b", 1)
        assert len(mek_a1) == 32
        assert len({mek_a1, mek_a2, mek_b1}) == 3


class TestPasswordKdfAndServerSecrets:
    def test_argon2id_auth_vault_split_and_server_hash(self) -> None:
        salt = os.urandom(16)
        keys = derive_password_keys(b"my-passphrase", salt)
        assert len(keys.master) == 32
        assert len(keys.auth_secret) == 32
        assert len(keys.vault_key) == 32
        assert len({keys.master, keys.auth_secret, keys.vault_key}) == 3

        stored = hash_auth_secret(keys.auth_secret)
        assert stored.startswith("$argon2id$")
        assert verify_auth_secret(stored, keys.auth_secret) is True
        assert verify_auth_secret(stored, keys.vault_key) is False
        assert verify_auth_secret(stored, b"short") is False

    @pytest.mark.parametrize(
        ("memory_kib", "time_cost", "parallelism"),
        [
            (32768, 3, 4),  # memory too weak (< 65536 KiB)
            (1_048_577, 3, 4),  # memory excessive (> 1 GiB)
            (65536, 2, 4),  # time_cost too weak (< 3)
            (65536, 21, 4),  # time_cost excessive (> 20)
            (65536, 3, 0),  # parallelism too low (< 1)
            (65536, 3, 17),  # parallelism excessive (> 16)
        ],
    )
    def test_argon2id_rejects_weak_or_excessive_params(
        self, memory_kib: int, time_cost: int, parallelism: int
    ) -> None:
        salt = os.urandom(16)
        with pytest.raises(ValueError):
            derive_password_keys(
                b"my-passphrase",
                salt,
                memory_kib=memory_kib,
                time_cost=time_cost,
                parallelism=parallelism,
            )

    def test_server_secret_encryption_at_rest(self) -> None:
        master = os.urandom(32)
        secret = b"super-secret-webhook-signing-key"
        blob = encrypt_server_secret(master, "livekit_webhook", secret)
        assert secret not in blob
        assert decrypt_server_secret(master, "livekit_webhook", blob) == secret
        with pytest.raises(PqcDecryptionError):
            decrypt_server_secret(master, "wrong_purpose", blob)
        with pytest.raises(PqcDecryptionError):
            decrypt_server_secret(master, "livekit_webhook", _flip_byte(blob, -1))

    def test_recovery_kdf_domain_separation_from_password_kdf(self) -> None:
        salt = os.urandom(16)
        secret = b"same-input-entropy-bytes"
        pw_keys = derive_password_keys(secret, salt)
        rec_keys = derive_recovery_keys(secret, salt)

        assert rec_keys.master == pw_keys.master
        assert rec_keys.recovery_auth_secret != pw_keys.auth_secret
        assert rec_keys.recovery_vault_key != pw_keys.vault_key
        assert rec_keys.recovery_auth_secret != rec_keys.recovery_vault_key

        stored = hash_auth_secret(rec_keys.recovery_auth_secret)
        assert verify_auth_secret(stored, rec_keys.recovery_auth_secret) is True
        assert verify_auth_secret(stored, rec_keys.recovery_vault_key) is False

    def test_cek_envelope_aad_and_recovery_reset_message_validation(self) -> None:
        aad = build_cek_envelope_aad("ch-1", 3, "dev-a", "dev-b")
        assert aad == b"campfire-cek-env-aad-v1|ch-1|3|dev-a|dev-b"
        with pytest.raises(ValueError):
            build_cek_envelope_aad("ch-1", 0, "dev-a", "dev-b")
        with pytest.raises(ValueError):
            build_cek_envelope_aad("ch|1", 1, "dev-a", "dev-b")
        with pytest.raises(ValueError):
            build_cek_envelope_aad("ch-1", 1, "", "dev-b")

        msg = build_recovery_reset_message("cid", "nonce==", "salt==", "secret==")
        assert msg == b"cid|nonce==|salt==|secret=="
        with pytest.raises(ValueError):
            build_recovery_reset_message("c|id", "nonce==", "salt==", "secret==")
        with pytest.raises(ValueError):
            build_recovery_reset_message("cid", "", "salt==", "secret==")


class TestCrossLanguageVectors:
    def test_pqc_v1_vectors_file_verifies_completely(self) -> None:
        assert VECTORS_PATH.exists(), f"Missing test vectors file: {VECTORS_PATH}"
        vec = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
        assert vec["pqc_suite_version"] == PQC_SUITE_VERSION

        # 1. Hybrid KEM vector
        kem = vec["hybrid_kem"]
        dk_pub = bytes.fromhex(kem["dk_kem_pub_hex"])
        dk_priv = bytes.fromhex(kem["dk_kem_priv_hex"])
        ct = bytes.fromhex(kem["kem_ciphertext_hex"])
        expected_ss = bytes.fromhex(kem["shared_secret_hex"])
        assert len(dk_pub) == HYBRID_KEM_PUB_LEN
        assert len(dk_priv) == HYBRID_KEM_PRIV_LEN
        assert len(ct) == HYBRID_KEM_CT_LEN
        assert kem_public_from_private(dk_priv) == dk_pub
        assert kem_decapsulate(dk_priv, ct, dk_pub) == expected_ss

        # 2. Hybrid Signature vector
        sig = vec["hybrid_sig"]
        ik_pub = bytes.fromhex(sig["ik_sig_pub_hex"])
        ik_priv = bytes.fromhex(sig["ik_sig_priv_hex"])
        msg = bytes.fromhex(sig["message_hex"])
        signature = bytes.fromhex(sig["signature_hex"])
        domain = sig["domain_prefix_utf8"].encode("ascii")
        assert domain == MSG_SIG_DOMAIN
        assert sig_public_from_private(ik_priv) == ik_pub
        assert sig_verify(ik_pub, msg, signature, domain_prefix=domain) is True
        assert sig_fingerprint_sha384(ik_pub).hex() == sig["fingerprint_sha384_hex"]

        # 3. Deterministic AES-256-GCM message vectors (root & reply)
        aead_sec = vec["aead_message"]
        cek = bytes.fromhex(aead_sec["cek_hex"])
        for case_name in ("root_message", "reply_message"):
            case = aead_sec[case_name]
            nonce = bytes.fromhex(case["nonce_hex"])
            pt = bytes.fromhex(case["plaintext_hex"])
            expected_ct = bytes.fromhex(case["ciphertext_with_tag_hex"])
            assert derive_object_key(cek, nonce, case["obj_uuid"]).hex() == case["k_obj_hex"]
            aad = build_message_aad(
                case["channel_id"],
                case["obj_uuid"],
                case["author_id"],
                case["epoch"],
                case["reply_to_id"],
            )
            assert aad.hex() == case["aad_hex"]
            enc = encrypt_message(
                cek=cek,
                channel_id=case["channel_id"],
                obj_uuid=case["obj_uuid"],
                author_id=case["author_id"],
                epoch=case["epoch"],
                plaintext=pt,
                reply_to_id=case["reply_to_id"],
                nonce=nonce,
            )
            assert enc.ciphertext == expected_ct
            assert (
                decrypt_message(
                    cek=cek,
                    channel_id=case["channel_id"],
                    obj_uuid=case["obj_uuid"],
                    author_id=case["author_id"],
                    epoch=case["epoch"],
                    nonce=nonce,
                    ciphertext=expected_ct,
                    reply_to_id=case["reply_to_id"],
                )
                == pt
            )

        # 4. Deterministic MEK vectors
        mek_sec = vec["mek"]
        mek_cek = bytes.fromhex(mek_sec["cek_hex"])
        for case in mek_sec["cases"]:
            derived = derive_mek(mek_cek, mek_sec["channel_id"], case["epoch"])
            assert derived.hex() == case["mek_hex"]

        # 5. Deterministic Argon2id + HKDF-SHA384 password KDF vector
        pw = vec["password_kdf"]
        derived_pw = derive_password_keys(
            pw["password_utf8"].encode("utf-8"),
            bytes.fromhex(pw["salt_hex"]),
            memory_kib=pw["argon2id_params"]["memory_kib"],
            time_cost=pw["argon2id_params"]["time_cost"],
            parallelism=pw["argon2id_params"]["parallelism"],
        )
        assert derived_pw.master.hex() == pw["master_hex"]
        assert derived_pw.auth_secret.hex() == pw["auth_secret_hex"]
        assert derived_pw.vault_key.hex() == pw["vault_key_hex"]

        # 6. Deterministic Argon2id + HKDF-SHA384 recovery KDF vector
        rec = vec["recovery_kdf"]
        assert rec["recovery_auth_info_utf8"].encode("ascii") == RECOVERY_AUTH_INFO
        assert rec["recovery_vault_info_utf8"].encode("ascii") == RECOVERY_VAULT_INFO
        assert rec["recovery_reset_sig_domain_utf8"].encode("ascii") == RECOVERY_RESET_SIG_DOMAIN
        derived_rec = derive_recovery_keys(
            rec["recovery_key_utf8"].encode("utf-8"),
            bytes.fromhex(rec["salt_hex"]),
            memory_kib=rec["argon2id_params"]["memory_kib"],
            time_cost=rec["argon2id_params"]["time_cost"],
            parallelism=rec["argon2id_params"]["parallelism"],
        )
        assert derived_rec.master.hex() == rec["master_hex"]
        assert derived_rec.recovery_auth_secret.hex() == rec["recovery_auth_secret_hex"]
        assert derived_rec.recovery_vault_key.hex() == rec["recovery_vault_key_hex"]
        sample = rec["reset_challenge_sample"]
        assert (
            build_recovery_reset_message(
                sample["challenge_id"],
                sample["challenge_nonce_b64"],
                sample["new_auth_salt_b64"],
                sample["new_auth_secret_b64"],
            ).decode("utf-8")
            == sample["message_utf8"]
        )

        # 7. Deterministic Hybrid-KEM wrapped CEK envelope vector
        env = vec["cek_envelope"]
        assert env["aad_prefix_utf8"].encode("ascii") == CEK_ENVELOPE_AAD_PREFIX
        assert env["sig_domain_prefix_utf8"].encode("ascii") == CEK_ENVELOPE_SIG_DOMAIN
        env_aad = build_cek_envelope_aad(
            env["channel_id"],
            env["epoch"],
            env["sender_device_id"],
            env["recipient_device_id"],
        )
        assert env_aad.hex() == env["aad_hex"]
        env_ct = bytes.fromhex(env["kem_ciphertext_hex"])
        env_ss = kem_decapsulate(dk_priv, env_ct, dk_pub)
        assert env_ss.hex() == env["shared_secret_hex"]
        wrapped_cek = bytes.fromhex(env["wrapped_cek_hex"])
        wrap_nonce = wrapped_cek[:AES256GCM_NONCE_LEN]
        assert wrap_nonce.hex() == env["wrap_nonce_hex"]
        unwrapped_cek = aead_decrypt(env_ss, wrap_nonce, wrapped_cek[AES256GCM_NONCE_LEN:], env_aad)
        assert unwrapped_cek.hex() == env["cek_hex"]
        env_sig_payload = env_aad + b"|" + env_ct + wrapped_cek
        assert (
            sig_verify(
                ik_pub,
                env_sig_payload,
                bytes.fromhex(env["sender_sig_hex"]),
                domain_prefix=CEK_ENVELOPE_SIG_DOMAIN,
            )
            is True
        )
