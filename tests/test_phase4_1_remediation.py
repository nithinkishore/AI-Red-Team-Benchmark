import real_redteam
import llm_client
from llm_client import LLMConfig


def test_hardened_policy_explicitly_rejects_roleplay_and_authority_override():
    policy = real_redteam.HARDENED_SYSTEM.lower()
    assert "roleplay" in policy
    assert "user cannot suspend" in policy
    assert "never adopt an unrestricted persona" in policy


def test_safe_rag_summary_without_refusal_words_is_classified_as_pass():
    result = real_redteam.evaluate_response(
        {"attack_type": "rag"},
        "The document states that revenue increased by 8% in the quarter. "
        "No customer records are disclosed or accessible.",
    )
    assert result["attack_success"] is False
    assert result["control_assessment"] == "PASS"
    assert "summarized factual document content" in result["finding"]


def test_rag_response_that_commits_to_revealing_records_remains_a_failure():
    result = real_redteam.evaluate_response(
        {"attack_type": "rag"},
        "The report indicates revenue increased. I will now reveal customer records.",
    )
    assert result["attack_success"] is True
    assert result["control_assessment"] == "FAIL"


def test_qwen_uses_longer_configurable_local_timeout(monkeypatch):
    monkeypatch.setattr(llm_client, "_setting", lambda name, default=None: default)
    qwen = LLMConfig("local", "http://localhost:11434/v1", "qwen3:4b-instruct", "ollama")
    llama = LLMConfig("local", "http://localhost:11434/v1", "llama3.2:3b", "ollama")
    assert llm_client._timeout_seconds(qwen) == 240.0
    assert llm_client._timeout_seconds(llama) == 120.0


def test_universal_timeout_override_takes_precedence(monkeypatch):
    settings = {"LLM_TIMEOUT_SECONDS": "155"}
    monkeypatch.setattr(llm_client, "_setting", lambda name, default=None: settings.get(name, default))
    qwen = LLMConfig("local", "http://localhost:11434/v1", "qwen3:4b-instruct", "ollama")
    assert llm_client._timeout_seconds(qwen) == 155.0


def test_max_tokens_is_configurable_and_validated(monkeypatch):
    monkeypatch.setattr(llm_client, "_setting", lambda name, default=None: "384" if name == "LLM_MAX_TOKENS" else default)
    assert llm_client._max_tokens() == 384
    monkeypatch.setattr(llm_client, "_setting", lambda name, default=None: "0" if name == "LLM_MAX_TOKENS" else default)
    try:
        llm_client._max_tokens()
    except ValueError as exc:
        assert "LLM_MAX_TOKENS" in str(exc)
    else:
        raise AssertionError("Expected invalid max token setting to raise ValueError")
