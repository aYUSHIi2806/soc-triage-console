"""Runtime AI provider configuration (Ollama local default + OpenRouter / NVIDIA NIM).

Security rules:
- API keys entered via the web UI are kept in server memory ONLY (never written to SQLite,
  never persisted to disk, never logged, and never echoed back in HTML or JSON).
- Local Ollama mode remains the default for local development.
"""

from __future__ import annotations

import os
import threading
from dataclasses import dataclass
from typing import Any, Literal

ProviderName = Literal["ollama", "openrouter", "nvidia_nim"]

PROVIDER_DEFAULTS: dict[str, dict[str, str]] = {
    "ollama": {
        "label": "Local Ollama (Default)",
        "base_url": "http://127.0.0.1:11434",
        "model": "qwen3.5:4b",
    },
    "openrouter": {
        "label": "OpenRouter (Bring Your Own Key)",
        "base_url": "https://openrouter.ai/api/v1",
        "model": "qwen/qwen-2.5-7b-instruct",
    },
    "nvidia_nim": {
        "label": "NVIDIA NIM (Bring Your Own Key)",
        "base_url": "https://integrate.api.nvidia.com/v1",
        "model": "meta/llama-3.1-8b-instruct",
    },
}

VALID_PROVIDERS = tuple(PROVIDER_DEFAULTS.keys())


@dataclass
class ActiveAIConfig:
    provider: str
    base_url: str
    model_name: str
    api_key: str = ""
    source: str = "env"  # "env" or "runtime_ui"


_LOCK = threading.Lock()
_RUNTIME_OVERRIDE: ActiveAIConfig | None = None


def set_runtime_ai_config(
    provider: str,
    model_name: str | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
) -> dict[str, Any]:
    """Store AI provider selection (and optional BYOK key) strictly in server memory."""
    global _RUNTIME_OVERRIDE
    norm_provider = (provider or "").strip().lower()
    if norm_provider not in PROVIDER_DEFAULTS:
        raise ValueError(f"Unsupported provider '{provider}'. Choose: {', '.join(VALID_PROVIDERS)}.")

    defaults = PROVIDER_DEFAULTS[norm_provider]
    clean_model = (model_name or "").strip() or defaults["model"]

    if norm_provider == "ollama":
        env_ollama_url = os.environ.get("OLLAMA_BASE_URL", defaults["base_url"]).strip()
        clean_base_url = (base_url or env_ollama_url).rstrip("/")
        clean_key = ""
    else:
        clean_base_url = (base_url or defaults["base_url"]).rstrip("/")
        # If user leaves key blank while already configured for same provider, preserve existing key
        supplied_key = (api_key or "").strip()
        with _LOCK:
            if supplied_key:
                clean_key = supplied_key
            elif _RUNTIME_OVERRIDE and _RUNTIME_OVERRIDE.provider == norm_provider and _RUNTIME_OVERRIDE.api_key:
                clean_key = _RUNTIME_OVERRIDE.api_key
            else:
                env_key_name = "OPENROUTER_API_KEY" if norm_provider == "openrouter" else "NVIDIA_NIM_API_KEY"
                clean_key = os.environ.get(env_key_name, "").strip()

        if not clean_key:
            raise ValueError(
                f"An API key is required for {defaults['label']}. Keys stay in memory only and are never saved to disk."
            )

    with _LOCK:
        _RUNTIME_OVERRIDE = ActiveAIConfig(
            provider=norm_provider,
            base_url=clean_base_url,
            model_name=clean_model,
            api_key=clean_key,
            source="runtime_ui",
        )
    return get_public_ai_status()


def clear_runtime_ai_config() -> dict[str, Any]:
    """Wipe any in-memory API key and revert to default environment/Ollama configuration."""
    with _LOCK:
        global _RUNTIME_OVERRIDE
        _RUNTIME_OVERRIDE = None
    return get_public_ai_status()


def get_active_ai_config() -> ActiveAIConfig:
    """Return active AI provider config (runtime override takes precedence over env)."""
    with _LOCK:
        if _RUNTIME_OVERRIDE is not None:
            return ActiveAIConfig(
                provider=_RUNTIME_OVERRIDE.provider,
                base_url=_RUNTIME_OVERRIDE.base_url,
                model_name=_RUNTIME_OVERRIDE.model_name,
                api_key=_RUNTIME_OVERRIDE.api_key,
                source=_RUNTIME_OVERRIDE.source,
            )

    env_provider = os.environ.get("SOC_AI_PROVIDER", "ollama").strip().lower()
    if env_provider not in PROVIDER_DEFAULTS:
        env_provider = "ollama"
    defaults = PROVIDER_DEFAULTS[env_provider]

    if env_provider == "ollama":
        return ActiveAIConfig(
            provider="ollama",
            base_url=os.environ.get("OLLAMA_BASE_URL", defaults["base_url"]).rstrip("/"),
            model_name=os.environ.get("OLLAMA_MODEL", defaults["model"]),
            api_key="",
            source="env",
        )

    env_key_name = "OPENROUTER_API_KEY" if env_provider == "openrouter" else "NVIDIA_NIM_API_KEY"
    return ActiveAIConfig(
        provider=env_provider,
        base_url=os.environ.get("SOC_AI_BASE_URL", defaults["base_url"]).rstrip("/"),
        model_name=os.environ.get("SOC_AI_MODEL", defaults["model"]),
        api_key=os.environ.get(env_key_name, "").strip(),
        source="env",
    )


def get_public_ai_status() -> dict[str, Any]:
    """Return non-sensitive AI configuration metadata safe for UI and JSON APIs."""
    cfg = get_active_ai_config()
    return {
        "provider": cfg.provider,
        "provider_label": PROVIDER_DEFAULTS[cfg.provider]["label"],
        "base_url": cfg.base_url,
        "model_name": cfg.model_name,
        "api_key_configured": bool(cfg.api_key),
        "api_key_display": "configured (in-memory only)" if cfg.api_key else "not required / not set",
        "source": cfg.source,
        "available_providers": [
            {
                "id": pid,
                "label": meta["label"],
                "default_base_url": meta["base_url"],
                "default_model": meta["model"],
            }
            for pid, meta in PROVIDER_DEFAULTS.items()
        ],
    }
