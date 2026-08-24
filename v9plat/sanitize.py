"""日志与输出脱敏。

规则：
- 敏感键名（BioKey/key_hash/sigma/私钥/主私钥/票据载荷等）的值一律替换为 [REDACTED]。
- 日志 filter 对最终文本再兜底一次模式擦除。
- 原始人脸图像（base64 大块）不出现在日志中。
"""

import logging
import re

SENSITIVE_KEYS = {
    "bio_key", "key_hash", "sigma", "mask", "master_key", "msk",
    "private_key", "sk_s", "sk_e", "registration_message",
    "images_b64", "image_b64", "embedding", "embeddings",
    "probe_embedding", "enrollment_embeddings", "st_net", "st_data",
    "credential", "warrant", "sig", "signature", "mac", "tgt",
    "password", "secret", "session_credential",
}

# 兜底文本擦除（键名后跟长十六进制/base64 片段）
_TEXT_PATTERNS = [
    re.compile(r'(?i)("?(?:bio_key|key_hash|sigma|master_key|sk_s|sk_e)"?'
               r'\s*[:=]\s*)"?[0-9a-fA-F+/]{16,}"?'),
]

REDACTED = "[REDACTED]"


def scrub(obj):
    """递归清洗 dict/list，返回新对象（不修改入参）。"""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if str(k).lower() in SENSITIVE_KEYS:
                out[k] = REDACTED
            else:
                out[k] = scrub(v)
        return out
    if isinstance(obj, (list, tuple)):
        return [scrub(x) for x in obj]
    return obj


def scrub_text(text: str) -> str:
    for p in _TEXT_PATTERNS:
        text = p.sub(r"\1" + REDACTED, text)
    return text


class SanitizingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = scrub_text(str(record.msg))
            if record.args:
                record.args = tuple(scrub_text(str(a)) if isinstance(a, str)
                                    else a for a in record.args)
        except Exception:
            pass
        return True


def setup_logging(level: str = "INFO") -> logging.Logger:
    logger = logging.getLogger("v9")
    if not logger.handlers:
        h = logging.StreamHandler()
        h.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s %(name)s %(message)s"))
        h.addFilter(SanitizingFilter())
        logger.addHandler(h)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    return logger


def log() -> logging.Logger:
    return logging.getLogger("v9")
