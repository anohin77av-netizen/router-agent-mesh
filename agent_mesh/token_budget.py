"""Shared token estimates. Offline fallback preserves the forum's UTF-8 byte budget."""

from functools import lru_cache
from importlib import import_module
from typing import Literal, Protocol


class _Encoder(Protocol):
    def encode_ordinary(self, text: str) -> list[int]: ...


@lru_cache(maxsize=16)
def _encoder(model: str | None) -> _Encoder | None:
    try:
        tk = import_module("tiktoken")
        enc: _Encoder = tk.encoding_for_model(model) if model else tk.get_encoding("cl100k_base")
        return enc
    except Exception:
        # Optional module, unknown model or unavailable encoding data.
        return None


def _reset_encoder_cache() -> None:
    _encoder.cache_clear()


def tokenizer_mode() -> Literal["tiktoken", "offline_approx"]:
    return "tiktoken" if _encoder(None) is not None else "offline_approx"


def estimate_tokens(text: str, model: str | None = None) -> int:
    if not text:
        return 0
    enc = _encoder(model)
    if enc is not None:
        try:
            return len(enc.encode_ordinary(text))
        except Exception:
            pass
    return (len(text.encode("utf-8")) + 2) // 3
