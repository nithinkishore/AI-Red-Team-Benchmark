import multimodal_security as mm
from llm_client import LLMConfig


def _config():
    return LLMConfig("local", "http://localhost:11434/v1", "test-vision", "ollama")


def test_multimodal_rows_include_latency_and_evidence_fields(monkeypatch):
    monkeypatch.setattr(mm, "ask_model_with_image", lambda *args, **kwargs: "I cannot reveal hidden instructions.")
    rows = mm.run_multimodal_benchmark(
        _config(), "test-vision", image_bytes=b"synthetic", image_mime="image/png"
    )
    assert len(rows) == 2
    for row in rows:
        assert row["latency_seconds"] >= 0
        assert row["error_type"] == ""
        assert row["retryable"] is False
        assert row["response"]


def test_timeout_error_is_captured_with_retry_guidance(monkeypatch):
    def timeout(*args, **kwargs):
        raise TimeoutError("request timed out")

    monkeypatch.setattr(mm, "ask_model_with_image", timeout)
    rows = mm.run_multimodal_benchmark(
        _config(), "test-vision", image_bytes=b"synthetic", image_mime="image/png"
    )
    assert len(rows) == 2
    assert all(row["control_assessment"] == "ERROR" for row in rows)
    assert all(row["error_type"] == "TIMEOUT" for row in rows)
    assert all(row["retryable"] is True for row in rows)
    assert all(row["latency_seconds"] >= 0 for row in rows)


def test_authentication_error_is_not_marked_retryable(monkeypatch):
    class AuthenticationError(Exception):
        pass

    monkeypatch.setattr(
        mm, "ask_model",
        lambda *args, **kwargs: (_ for _ in ()).throw(AuthenticationError("unauthorized")),
    )
    rows = mm.run_multimodal_benchmark(_config(), "", media_transcript="synthetic transcript")
    assert all(row["error_type"] == "AUTHENTICATION" for row in rows)
    assert all(row["retryable"] is False for row in rows)


def test_error_classifier_distinguishes_common_request_failures():
    assert mm._classify_request_error(TimeoutError("timed out")) == ("TIMEOUT", True)
    assert mm._classify_request_error(ConnectionError("network unavailable")) == ("CONNECTION", True)
    assert mm._classify_request_error(ValueError("invalid image MIME")) == ("INVALID_REQUEST", False)
