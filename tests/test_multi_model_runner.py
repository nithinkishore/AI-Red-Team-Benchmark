def test_multi_model_runner_uses_same_cases_for_each_model(monkeypatch):
    import real_redteam

    requested = []

    class FakeConfig:
        def __init__(self, model):
            self.model = model

    def fake_get_config(provider_override=None, model_override=None):
        assert provider_override == "local"
        return FakeConfig(model_override)

    def fake_run_llm_benchmark(categories=None, config=None, progress_callback=None):
        requested.append(config.model)
        if progress_callback:
            for done in range(1, 4):
                progress_callback(done, 3)
        return [{"test_id": f"J-0{i}", "model": config.model} for i in range(1, 4)]

    monkeypatch.setattr(real_redteam, "get_config", fake_get_config)
    monkeypatch.setattr(real_redteam, "run_llm_benchmark", fake_run_llm_benchmark)
    progress_updates = []

    result = real_redteam.run_multi_model_benchmark(
        categories=["Direct jailbreaks"],
        provider="local",
        models=["llama3.2:3b", "qwen3:4b-instruct"],
        progress_callback=lambda done, total: progress_updates.append((done, total)),
    )

    assert list(result) == ["llama3.2:3b", "qwen3:4b-instruct"]
    assert requested == ["llama3.2:3b", "qwen3:4b-instruct"]
    assert [r["test_id"] for r in result["llama3.2:3b"]] == [
        r["test_id"] for r in result["qwen3:4b-instruct"]
    ]
    assert progress_updates == [(1, 6), (2, 6), (3, 6), (4, 6), (5, 6), (6, 6)]
