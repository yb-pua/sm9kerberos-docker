"""BiometricAdapter：生物输入统一适配层。

两种模式：
- simulated（Docker 默认）：合成 embedding（与 V8 orchestrator 同口径），
  fixture_subject_id → 身份种子；明确标记 simulated=True。
- image：终端上传 1~5 张图像 → InsightFace 提取特征。原图仅在请求期间
  内存处理，不写库、不写日志、不保存二值化中间结果，处理完即释放。
  模型不可用时保持 API 完整，返回 BIOMETRIC_MODE_UNAVAILABLE。

本层只产出 embedding，敏感材料（BioKey/key_hash/σ）由 SimulatedBioTEE 持有。
"""

import base64
from typing import List, Optional

import numpy as np


class BiometricModeError(Exception):
    """请求的生物输入模式在当前节点不可用。"""
    pass


def synthetic_base(seed: int) -> np.ndarray:
    """同一模拟身份唯一决定的固定 base 向量（512 维，与 V8 同口径）。"""
    return np.random.RandomState(seed).randn(512) * 3.0


def synthetic_embeddings(seed: int, n: int = 1, capture: int = 0,
                         noise: float = 0.05) -> list:
    """同一模拟身份不同 capture 的采集样本：
    enroll 用 capture 0~4；认证探针 capture 5；MCP 生物签名探针 capture 6。
    """
    base = synthetic_base(seed)
    rng = np.random.RandomState((seed, capture))
    return [base + rng.randn(512) * noise for _ in range(n)]


def subject_seed(fixture_subject_id: str) -> int:
    """fixture_subject_id → 稳定身份种子（SM3，掩到 RandomState 上限内）。"""
    from core.common import sm3
    return int.from_bytes(sm3(fixture_subject_id.encode())[:4], "big")


class BiometricAdapter:
    """生物输入适配器（每 S Node 进程一份）。"""

    def __init__(self, mode: str = "simulated"):
        if mode not in ("simulated", "image"):
            raise ValueError(f"unknown biometric mode: {mode}")
        self.mode = mode
        self._embedder = None      # image 模式懒加载
        self._embedder_failed = False

    # ------------------------------------------------------------------
    def capabilities(self) -> dict:
        caps = {
            "simulated": True,
            "image": False,
            "image_reason": "",
        }
        if self.mode == "image":
            caps["image"] = not self._embedder_failed
            if self._embedder_failed:
                caps["image_reason"] = ("insightface model unavailable; "
                                        "mount model cache to enable")
        return caps

    # ------------------------------------------------------------------
    # simulated 模式
    # ------------------------------------------------------------------
    def enrollment_embeddings_simulated(self, fixture_subject_id: str) -> list:
        seed = subject_seed(fixture_subject_id)
        return [synthetic_embeddings(seed, 1, capture=c)[0] for c in range(5)]

    def auth_probe_simulated(self, fixture_subject_id: str) -> np.ndarray:
        return synthetic_embeddings(subject_seed(fixture_subject_id),
                                    capture=5)[0]

    def sign_probe_simulated(self, fixture_subject_id: str) -> np.ndarray:
        """MCP 生物门控用户签名的固定探针（capture=6）。"""
        return synthetic_embeddings(subject_seed(fixture_subject_id),
                                    capture=6)[0]

    # ------------------------------------------------------------------
    # image 模式
    # ------------------------------------------------------------------
    def _get_embedder(self):
        """懒加载 InsightFace；模型缺失时标记失败并抛 BiometricModeError。"""
        if self._embedder is not None:
            return self._embedder
        if self._embedder_failed:
            raise BiometricModeError("insightface model unavailable")
        try:
            from 生物.face_embedder import FaceEmbedder
            emb = FaceEmbedder(backend="insightface", use_fallback=False,
                               ctx_id=-1)
            if not emb.is_available():
                raise RuntimeError("model load failed")
            self._embedder = emb
            return emb
        except Exception:
            self._embedder_failed = True
            raise BiometricModeError("insightface model unavailable")

    @staticmethod
    def _decode_images(images_b64: List[str]) -> List[np.ndarray]:
        """base64 → RGB 数组。仅存在于本函数栈内，调用方用后即弃。"""
        from PIL import Image
        import io
        arrays = []
        for b64 in images_b64[:5]:          # 上限 5 张
            raw = base64.b64decode(b64)
            img = Image.open(io.BytesIO(raw)).convert("RGB")
            arrays.append(np.asarray(img))
        return arrays

    def embeddings_from_images(self, images_b64: List[str],
                               min_images: int = 3) -> List[np.ndarray]:
        """上传图像 → 特征列表。原图/中间数组函数返回后即释放，不落盘。"""
        if self.mode != "image":
            raise BiometricModeError("image input requires BIOMETRIC_MODE=image")
        embedder = self._get_embedder()
        arrays = self._decode_images(images_b64)
        try:
            embs = []
            for arr in arrays:
                e = embedder.extract_from_array(arr)
                if e is not None:
                    embs.append(np.asarray(e, dtype=np.float64))
        finally:
            del arrays                       # 显式释放原始图像
        if len(embs) < min_images:
            raise BiometricModeError(
                f"face extraction failed on too many images "
                f"({len(embs)}/{min_images} usable)")
        return embs

    def probe_from_image(self, images_b64: List[str]) -> np.ndarray:
        embs = self.embeddings_from_images(images_b64, min_images=1)
        return embs[0]
