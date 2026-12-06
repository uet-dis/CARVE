from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # LLM Primary
    llm_primary_provider: str = "openai_compat"
    llm_primary_api_key: str = ""
    llm_primary_base_url: str = "https://api.cerebras.ai/v1"
    llm_primary_model: str = "zai-glm-4.7"
    llm_primary_temperature: float = 0.1
    llm_primary_max_tokens: int = 2048
    llm_primary_reasoning_effort: str = ""   # gpt-oss: low|medium|high ('' = do not send)

    # LLM Fast
    llm_fast_provider: str = "openai_compat"
    llm_fast_api_key: str = ""
    llm_fast_base_url: str = "https://api.cerebras.ai/v1"
    llm_fast_model: str = "llama3.1-8b"
    llm_fast_temperature: float = 0.0
    llm_fast_max_tokens: int = 512
    llm_fast_reasoning_effort: str = ""

    llm_timeout_seconds: int = 10

    # Redis — DB 0 = agent state (dedup, cache, eval-flushable),
    # DB 1 = events stream (traffic + violations, 7-day retention, NOT flushed by eval)
    redis_url: str = "redis://localhost:6379/0"
    redis_events_url: str = "redis://localhost:6379/1"
    events_retention_days: int = 7
    events_max_total: int = 100_000

    # Postgres
    postgres_url: str = "postgresql+asyncpg://ztuser:change-me@localhost:5432/zerotrust"

    # Neo4j Knowledge Graph (replaces in-memory NetworkX KG)
    neo4j_uri: str = "bolt://neo4j:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = ""  # set NEO4J_PASSWORD

    # IDS Agent
    ids_agent_url: str = "http://ids-agent:8766"

    # Pipeline filters
    filter_severity_min: int = 2
    filter_dedup_window_seconds: int = 30
    filter_rate_limit_per_minute: int = 30
    filter_whitelist_ips: str = "10.10.6.238,192.168.122.20,192.168.122.21"

    # Safety guardrails
    agent_dry_run: bool = True
    agent_confidence_auto_enforce: float = 0.85
    agent_confidence_notify: float = 0.70
    agent_confidence_hold: float = 0.50
    agent_self_consistency_runs: int = 3
    agent_self_consistency_min_agree: int = 2

    # Blast radius
    safety_max_rules_per_minute: int = 5
    safety_max_unverified_rules_per_minute: int = 3
    safety_max_total_agent_rules: int = 50
    safety_max_rules_per_ip: int = 3
    safety_per_ip_window_seconds: int = 300
    safety_ttl_min_seconds: int = 60
    safety_ttl_max_seconds: int = 3600

    # Circuit breaker
    safety_circuit_fail_threshold: int = 3
    safety_circuit_halt_seconds: int = 300

    # Response cache (Phase B — Redis-backed PolicyIntent cache)
    response_cache_enabled: bool = True
    response_cache_ttl_seconds: int = 60

    # Langfuse — LLM observability (self-hosted v2)
    langfuse_enabled: bool = True
    langfuse_host: str = "http://langfuse:3000"
    langfuse_public_key: str = ""
    langfuse_secret_key: str = ""

    # Observability
    log_level: str = "INFO"

    # Compiled response policy (src/compiler). Off by default; when enabled the program
    # answers covered alerts before any model call and abstentions use the full pipeline.
    compiled_policy_enabled: bool = False
    compiled_policy_path: str = "compiled/policy.json"

    @property
    def filter_whitelist_ip_list(self) -> list[str]:
        return [ip.strip() for ip in self.filter_whitelist_ips.split(",") if ip.strip()]


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings
