# llm_factory.py
import os
from pathlib import Path
from typing import Callable, List, Optional, Tuple
from dotenv import load_dotenv
from langchain_core.messages import BaseMessage
from langchain_groq import ChatGroq
from langchain_ollama import ChatOllama

from utils.logging_config import get_logger

logger = get_logger(__name__)

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(dotenv_path=BASE_DIR / ".env", override=True, encoding="utf-8-sig")

GROQ_FAST_MODEL = os.getenv("GROQ_FAST_MODEL", "openai/gpt-oss-20b")
GROQ_REASONING_MODEL = os.getenv("GROQ_REASONING_MODEL", "openai/gpt-oss-120b")
OLLAMA_FALLBACK_MODEL = os.getenv("OLLAMA_FALLBACK_MODEL", "llama3.1")
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")


def _has_valid_groq_key() -> bool:
    key = (os.getenv("GROQ_API_KEY") or "").strip()
    return bool(key) and key.startswith("gsk_") and key not in (
        "gsk_my_key",
        "gsk_your_actual_groq_key_here",
    )


def _validate_response(
    resp: object,
    validator: Optional[Callable[[str], bool]] = None,
) -> str:
    content_raw = getattr(resp, "content", "")
    content = content_raw if isinstance(content_raw, str) else str(content_raw)
    if not content or not content.strip():
        raise ValueError("Empty response received from LLM.")

    meta = getattr(resp, "response_metadata", {}) or {}
    finish_reason = str(meta.get("finish_reason", "")).lower()
    if finish_reason == "length":
        raise ValueError("Truncated response (finish_reason=length).")

    if validator is not None and not validator(content):
        raise ValueError("Response failed completeness validation.")

    return content


def invoke_llm_with_failover(
    messages: List[BaseMessage],
    tier: str = "reasoning",
    temperature: float = 0.1,
    json_mode: bool = False,
    validator: Optional[Callable[[str], bool]] = None,
) -> Tuple[str, str, List[str]]:
    """
    Invokes the assigned Groq open-weight LLM with automatic fallback:
      - reasoning tier: Groq gpt-oss-120b -> Groq gpt-oss-20b (Cloud Fast-Tier Fallback) -> Ollama llama3.1
      - fast tier: Groq gpt-oss-20b -> Ollama llama3.1
    Supports native JSON mode and rejects empty/truncated outputs so failover triggers cleanly.
    """
    warnings: List[str] = []

    groq_candidates = (
        [GROQ_FAST_MODEL]
        if tier == "fast"
        else [GROQ_REASONING_MODEL, GROQ_FAST_MODEL]
    )

    # 1. Primary & Cloud Fast-Tier Fallback: Groq Free-Tier Open-Weight Models
    if _has_valid_groq_key():
        for idx, model_name in enumerate(groq_candidates):
            try:
                kwargs = {
                    "model": model_name,
                    "temperature": temperature,
                    "max_tokens": 4096,
                    "max_retries": 1,
                    "timeout": 45,
                }
                if json_mode:
                    kwargs["model_kwargs"] = {"response_format": {"type": "json_object"}}

                llm = ChatGroq(**kwargs)
                resp = llm.invoke(messages)
                content = _validate_response(resp, validator=validator)

                label = (
                    f"Groq ({model_name})"
                    if idx == 0
                    else f"Groq Cloud Fast-Tier Fallback ({model_name})"
                )
                logger.info("LLM call succeeded via %s", label)
                return content, label, warnings
            except Exception as e:
                err_msg = str(e)
                reason = "HTTP 429 Rate Limit" if "429" in err_msg else type(e).__name__
                warn_text = f"Groq [{model_name}] failed ({reason}): {err_msg[:140]}"
                warnings.append(warn_text)
                logger.warning(warn_text)
    else:
        warn_text = "GROQ_API_KEY missing or placeholder - routing directly to local Ollama."
        warnings.append(warn_text)
        logger.info(warn_text)

    # 2. Automatic Failover: Local Ollama Instance
    try:
        ollama_kwargs = {
            "model": OLLAMA_FALLBACK_MODEL,
            "base_url": OLLAMA_BASE_URL,
            "temperature": temperature,
        }
        if json_mode:
            ollama_kwargs["format"] = "json"

        ollama_llm = ChatOllama(**ollama_kwargs)
        resp = ollama_llm.invoke(messages)
        content = _validate_response(resp, validator=validator)

        label = f"Ollama Local Failover ({OLLAMA_FALLBACK_MODEL})"
        logger.info("LLM call succeeded via %s", label)
        return content, label, warnings
    except Exception as e:
        logger.error("All LLM providers failed: %s", str(e))
        raise RuntimeError(
            f"All LLM providers failed. Warnings: {warnings}. Ollama error: {str(e)}"
        ) from e
