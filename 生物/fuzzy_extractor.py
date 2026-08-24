"""
模糊提取器（非存储式）：code-offset + RS(255,191,t=32)。

构造：登记 Gen：W=稳定序列 → bio_key=SM3(W) → payload → C=RS_encode → σ=C⊕W_ext。
验证 Rep：W'→ C'=σ⊕W'_ext → RS_decode → bio_key' → key_hash=SM3(bio_key') 校验。
"""

from typing import Dict, Optional, Tuple

import numpy as np

from core.common import rand_bytes, sm3
from 生物.stable_bits import bits_to_bytes

RS_N = 255
RS_K = 191
RS_T = 32

try:
    import reedsolo
    REEDSOLO_AVAILABLE = True
except ImportError:
    REEDSOLO_AVAILABLE = False

_rs_codec = None


def _get_codec():
    global _rs_codec
    if _rs_codec is None:
        if REEDSOLO_AVAILABLE:
            _rs_codec = reedsolo.RSCodec(nsym=RS_N - RS_K, nsize=RS_N)
        else:
            _rs_codec = None
    return _rs_codec


def rs_encode(payload: bytes) -> bytes:
    if REEDSOLO_AVAILABLE:
        return bytes(_get_codec().encode(payload))
    return _fallback_encode(payload)


def rs_decode(code: bytes) -> Tuple[bytes, int]:
    if REEDSOLO_AVAILABLE:
        decoded, _rmesecc, errata_pos = _get_codec().decode(code)
        return bytes(decoded), len(errata_pos)
    return _fallback_decode(code)


def _fallback_encode(payload: bytes) -> bytes:
    return b"".join(bytes([b]) * 3 for b in payload)


def _fallback_decode(code: bytes) -> Tuple[bytes, int]:
    n = len(code) // 3
    out = bytearray()
    errors = 0
    for i in range(n):
        votes = code[i * 3:i * 3 + 3]
        if votes[0] == votes[1] or votes[0] == votes[2]:
            out.append(votes[0])
        else:
            out.append(votes[1])
        if not (votes[0] == votes[1] == votes[2]):
            errors += 1
    return bytes(out), errors


class FuzzyExtractor:
    def __init__(self, num_bits: int = 256, dim: int = 512,
                 max_correct: int = 28):
        self.num_bits = num_bits
        self.dim = dim
        self.max_correct = max_correct
        if num_bits % 8 != 0:
            raise ValueError("num_bits must be a multiple of 8")
        if num_bits // 8 > RS_K:
            raise ValueError("num_bits too large for RS(255,191) payload")

    def gen(self, stable_bits: np.ndarray, index_mask: np.ndarray) -> Tuple[bytes, Dict]:
        bits = np.asarray(stable_bits, dtype=np.uint8).ravel()
        mask = np.asarray(index_mask, dtype=np.uint8).ravel()
        if bits.size != self.num_bits:
            raise ValueError(f"stable_bits size {bits.size} != {self.num_bits}")
        if mask.size != self.dim:
            raise ValueError(f"index_mask size {mask.size} != {self.dim}")

        W = bits_to_bytes(bits)
        bio_key = sm3(W)
        salt = rand_bytes(32, "fe_gen_salt")

        payload = bio_key + salt + rand_bytes(
            RS_K - len(bio_key) - len(salt), "fe_gen_pad")
        codeword = rs_encode(payload)
        assert len(codeword) == RS_N

        w_ext = W + bytes(RS_N - len(W))
        offset = bytes(c ^ w for c, w in zip(codeword, w_ext))

        sigma = {
            "offset": offset,
            "mask": np.packbits(mask).tobytes(),
            "rs_n": RS_N,
            "rs_k": RS_K,
            "rs_t": RS_T,
            "num_bits": self.num_bits,
            "dim": self.dim,
            "codec": "reedsolo" if REEDSOLO_AVAILABLE else "simulated-repetition",
        }
        return bio_key, sigma

    def rep(self, probe_bits: np.ndarray, sigma: Dict,
            key_hash: Optional[bytes] = None) -> Optional[bytes]:
        bits = np.asarray(probe_bits, dtype=np.uint8).ravel()
        if bits.size != self.num_bits:
            raise ValueError(f"probe_bits size {bits.size} != {self.num_bits}")

        offset = sigma["offset"]
        if len(offset) != RS_N:
            return None
        w_ext = bits_to_bytes(bits) + bytes(RS_N - self.num_bits // 8)
        noisy_codeword = bytes(c ^ w for c, w in zip(offset, w_ext))
        try:
            payload, n_corrected = rs_decode(noisy_codeword)
        except Exception:
            return None
        if len(payload) != RS_K:
            return None
        if n_corrected > self.max_correct:
            return None
        bio_key = bytes(payload[: self.num_bits // 8])
        if key_hash is not None and not self.verify_key(bio_key, key_hash):
            return None
        return bio_key

    def verify_key(self, bio_key: bytes, key_hash: bytes) -> bool:
        return sm3(bio_key) == key_hash

    def key_hash(self, bio_key: bytes) -> bytes:
        return sm3(bio_key)

    @staticmethod
    def unpack_mask(mask_bytes: bytes, dim: int) -> np.ndarray:
        mask = np.unpackbits(np.frombuffer(mask_bytes, dtype=np.uint8))
        return mask[:dim].astype(np.uint8)

    def helper_uses_reedsolo(self) -> bool:
        return REEDSOLO_AVAILABLE
