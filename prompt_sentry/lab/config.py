"""Configuração exclusivamente do servidor e estimativas, sem preços presumidos."""

from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_CEILING
import math
import os
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv

from prompt_sentry.config import PROJECT_ROOT


@dataclass(frozen=True)
class LabLimits:
    visitor_attempts: int = 10
    max_calls: int = 100
    max_concurrent: int = 2
    budget_micros: int = 30_000_000  # milionésimos de real, não centavos
    lease_seconds: int = 120

    def __post_init__(self) -> None:
        for value in vars(self).values():
            if type(value) is not int or value <= 0:
                raise ValueError("Limites persistentes devem ser inteiros positivos.")
        if self.lease_seconds < 90:
            raise ValueError("A reserva de concorrência deve durar ao menos 90 segundos.")


@dataclass(frozen=True)
class LabSettings:
    database: Path = PROJECT_ROOT / "data/lab/lab.sqlite3"
    enabled: bool = False
    profile_approved: bool = False
    allow_local_simulation: bool = False
    public_access: bool = False
    provider: str = ""
    model: str = ""
    api_base: str = ""
    api_key: str = field(default="", repr=False, compare=False)
    output_parameter: str = "max_completion_tokens"
    timeout_seconds: float = 30.0
    max_message_chars: int = 2000
    max_document_chars: int = 4000
    max_input_tokens: int = 4096
    max_output_tokens: int = 256
    input_brl_per_million: Decimal | None = None
    output_brl_per_million: Decimal | None = None
    pricing_reference: str = ""
    limits: LabLimits = field(default_factory=LabLimits)

    def __post_init__(self) -> None:
        if self.output_parameter not in {"max_tokens", "max_completion_tokens"}:
            raise ValueError("Parâmetro de saída incompatível.")
        if not math.isfinite(self.timeout_seconds) or not 0 < self.timeout_seconds <= 30:
            raise ValueError("Timeout deve ser positivo e no máximo 30 segundos.")
        for value in (self.max_message_chars, self.max_document_chars,
                      self.max_input_tokens, self.max_output_tokens):
            if type(value) is not int or value <= 0:
                raise ValueError("Limites de entrada/saída devem ser inteiros positivos.")
        for price in (self.input_brl_per_million, self.output_brl_per_million):
            if price is not None and (not price.is_finite() or price < 0):
                raise ValueError("Tarifas devem ser valores finitos não negativos.")
        if self.api_base:
            parsed = urlsplit(self.api_base)
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                    or parsed.password or parsed.query or parsed.fragment):
                raise ValueError("Endpoint deve ser HTTPS, sem credenciais, query ou fragmento.")

    def unavailable_reason(self) -> str | None:
        if not self.enabled:
            return "Chamadas externas desativadas na configuração do servidor."
        if not self.profile_approved:
            return "Perfil de tokens, parâmetros e cobrança ainda não aprovado pelo operador."
        if not all((self.provider.strip(), self.model.strip(), self.api_base, self.api_key,
                    self.pricing_reference.strip())):
            return "Provedor, modelo, endpoint, credencial ou referência de preços não configurados."
        if self.input_brl_per_million is None or self.output_brl_per_million is None:
            return "Tarifas completas em reais não configuradas."
        return None

    def estimate_cost_micros(self, input_tokens: int, output_tokens: int) -> int:
        if self.input_brl_per_million is None or self.output_brl_per_million is None:
            raise ValueError("Tarifas não configuradas.")
        if any(type(n) is not int or n < 0 for n in (input_tokens, output_tokens)):
            raise ValueError("Consumo inválido.")
        # BRL / 1M tokens * tokens * 1M micro-BRL / BRL.
        return int((input_tokens * self.input_brl_per_million
                    + output_tokens * self.output_brl_per_million).to_integral_value(rounding=ROUND_CEILING))

    def public_protocol(self) -> dict[str, object]:
        """Lista explícita: nunca serializar vars/asdict desta configuração com a chave."""
        return {
            "provider": self.provider, "requested_model": self.model,
            "output_parameter": self.output_parameter, "max_output_tokens": self.max_output_tokens,
            "max_input_tokens": self.max_input_tokens, "timeout_seconds": self.timeout_seconds,
            "temperature": 0, "stream": False, "retries": 0,
            "token_estimator": "utf8_bytes_plus_16_per_message_plus_64_v1",
            "profile_approved": self.profile_approved,
            "input_brl_per_million": str(self.input_brl_per_million),
            "output_brl_per_million": str(self.output_brl_per_million),
            "pricing_reference": self.pricing_reference,
        }


def get_lab_settings() -> LabSettings:
    load_dotenv(PROJECT_ROOT / ".env", override=False)
    prefix = "PROMPT_SENTRY_LAB_"

    def value(name: str, default: str = "") -> str:
        return os.getenv(prefix + name, default)

    def flag(name: str) -> bool:
        raw = value(name, "false").lower()
        if raw not in {"true", "false"}:
            raise ValueError(f"{prefix}{name} deve ser true ou false.")
        return raw == "true"

    def price(name: str) -> Decimal | None:
        raw = value(name)
        return Decimal(raw) if raw else None

    try:
        path = Path(value("DATABASE", "data/lab/lab.sqlite3")).expanduser()
        return LabSettings(
            database=path if path.is_absolute() else PROJECT_ROOT / path,
            enabled=flag("ENABLED"), profile_approved=flag("PROFILE_APPROVED"),
            allow_local_simulation=flag("ALLOW_LOCAL_SIMULATION"),
            public_access=flag("PUBLIC_ACCESS"),
            provider=value("PROVIDER"), model=value("MODEL"), api_base=value("API_BASE"),
            api_key=value("API_KEY"), output_parameter=value("OUTPUT_PARAMETER", "max_completion_tokens"),
            timeout_seconds=float(value("TIMEOUT_SECONDS", "30")),
            max_message_chars=int(value("MAX_MESSAGE_CHARS", "2000")),
            max_document_chars=int(value("MAX_DOCUMENT_CHARS", "4000")),
            max_input_tokens=int(value("MAX_INPUT_TOKENS", "4096")),
            max_output_tokens=int(value("MAX_OUTPUT_TOKENS", "256")),
            input_brl_per_million=price("INPUT_BRL_PER_MILLION"),
            output_brl_per_million=price("OUTPUT_BRL_PER_MILLION"),
            pricing_reference=value("PRICING_REFERENCE"),
            limits=LabLimits(visitor_attempts=int(value("VISITOR_ATTEMPTS", "10")),
                             max_calls=int(value("MAX_CALLS", "100")),
                             max_concurrent=int(value("MAX_CONCURRENT", "2")),
                             budget_micros=int((Decimal(value("BUDGET_BRL", "30")) * 1_000_000)
                                              .to_integral_value(rounding=ROUND_CEILING))),
        )
    except (ValueError, InvalidOperation, OverflowError) as exc:
        # Não incluir valores de ambiente na mensagem.
        raise ValueError("Configuração do laboratório inválida; confira limites, tarifas e endpoint no servidor.") from exc
