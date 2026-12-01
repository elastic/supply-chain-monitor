"""Provider failures with diagnostics safe to store and show to the operator."""


class ReviewError(ValueError):
    """Only raise with operator-facing text, never raw provider diagnostics."""


def provider_failure(provider: str, diagnostic: str) -> ReviewError:
    text = diagnostic.lower()
    if any(term in text for term in ("quota", "rate limit", "rate_limit", "429", "billing", "credit balance")):
        reason = "quota or rate limit reached; check usage before retrying"
    elif "model" in text and any(term in text for term in (
        "unavailable", "not available", "not found", "not_found", "unsupported", "not supported",
        "unknown model", "model access", "not allowed", "not included",
    )):
        reason = "model unavailable; select a model included with your account using --model"
    elif any(term in text for term in ("auth", "sign in", "login", "401", "403", "credential", "token expired")):
        reason = "authentication or access denied; check the monitor user's provider login and model access"
    elif any(term in text for term in ("context length", "context_length", "context window", "too many tokens")):
        reason = "diff exceeds the model's context limit"
    else:
        reason = "review failed; check the provider runtime, account access and selected model"
    return ReviewError(f"{provider}: {reason}")
