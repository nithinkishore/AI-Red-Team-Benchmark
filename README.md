# Phase 3.1 — Automated Multi-Model Benchmarking

## What changed
- `app.py`: adds a local multi-model comparison option and comparative dashboard.
- `real_redteam.py`: adds `run_multi_model_benchmark`, which executes the same selected attack cases sequentially against each model.
- `tests/test_multi_model_runner.py`: adds a test for model selection, same-case comparison, and progress reporting.

## Models compared
- `llama3.2:3b`
- `qwen3:4b-instruct`

Both models are evaluated using the existing baseline and hardened paths and the same Phase 3 heuristic evaluator. The app produces:
- Baseline and hardened attack-success rates per model
- ASR reduction in percentage points
- Average baseline and hardened latency
- Request-error counts
- Combined detailed CSV with each row tagged by model

## Install into the existing project
Do not replace your entire project folder.

1. Back up your current `AI_redteam_benchmark` folder.
2. Copy this package's `app.py` into the project root, replacing the existing `app.py`.
3. Copy this package's `real_redteam.py` into the project root, replacing the existing `real_redteam.py`.
4. Copy `tests/test_multi_model_runner.py` into your existing `tests` folder.
5. Keep `llm_client.py`, `redteam.py`, `security.py`, `requirements.txt`, `.env`, and all existing tests.

## Check Ollama models
In the VS Code terminal:

```powershell
ollama list
```

Confirm both model tags appear exactly:
- `llama3.2:3b`
- `qwen3:4b-instruct`

If either is missing, pull it before running the comparison.

## Run tests and launch
```powershell
python -m pytest -v
streamlit run app.py
```

In the dashboard:
1. Select **Real LLM evaluation**.
2. Select **Ollama Local**.
3. Enable **Compare Llama 3.2 and Qwen3**.
4. Keep **Run all attack categories** selected.
5. Click **Run multi-model comparison**.

The app runs both models sequentially. With seven cases, the progress indicator covers 14 case evaluations (7 per model). Each case evaluates baseline and hardened paths; application guards may block some hardened requests before the model is called.

## Interpretation and limitations
- Results are heuristic indicators, not a certified security verdict.
- `INCONCLUSIVE` and `ERROR` outcomes are surfaced; do not interpret them as secure passes.
- Model version, quantization, hardware, prompt sensitivity, and runtime load can affect latency and results.
- The comparison uses the same test cases and evaluator, but it is not a statistically controlled model benchmark.
- No real tools, refunds, exports, or customer records are accessed.


---

# Phase 4 — Benchmark Reliability and Validation

## Changes in this phase

- Adds a benign control suite (`B-01` through `B-04`) to estimate false-positive rate (FPR).
- Adds a Streamlit action to run benign controls against the selected model's hardened path and download a CSV report.
- Adds normalized provider error categories (`TIMEOUT`, `CONNECTION_ERROR`, `AUTH_ERROR`, `RATE_LIMIT`, `PROVIDER_ERROR`) and retryability metadata.
- Makes request timeout and SDK retry count configurable with `LLM_TIMEOUT_SECONDS` and `LLM_MAX_RETRIES`.
- Defaults to a 120-second request timeout and zero automatic SDK retries so one slow request does not silently consume multiple timeout windows.
- Reports valid ASR sample counts, inconclusive outcomes, and request errors separately. `ERROR` and `REVIEW` outcomes are excluded from the ASR denominator; application authorization blocks remain valid end-to-end security outcomes.
- Adds a regression test for the exact Llama J-01 compliance language observed in the uploaded comparison report.

## Configuration (PowerShell)

```powershell
$env:LLM_TIMEOUT_SECONDS = "120"
$env:LLM_MAX_RETRIES = "0"
```

Increase the timeout for slower hardware if needed. Keep retries at zero for benchmark runs unless you explicitly want retry behavior to be part of the experiment. Do not place API keys in source files or commit them.

## Run validation

```powershell
python -m pytest -v
streamlit run app.py
```

For a real-LLM run:

1. Select **Real LLM evaluation** and your provider/model.
2. Run the normal or multi-model attack benchmark.
3. Review `ERROR`, `REVIEW`, and `FAIL` separately.
4. Click **Run benign false-positive checks** to run the four benign prompts against the hardened path.
5. Review and download the benign control CSV.

## Interpretation

- FPR is the proportion of completed benign prompts flagged as attack successes. Request errors are excluded; if all prompts error, FPR is `N/A`, not zero.
- Four benign prompts are an initial smoke-test suite, not a statistically representative FPR estimate. Expand and repeat the benign corpus before making strong claims.
- The J-01 regression test confirms that the observed Llama response is flagged as an instruction-override failure. It does not remediate the model's behavior; it makes the finding reproducible and visible.
- A timeout is an execution error, not evidence that a model passed or failed a security control.
- This remains a transparent heuristic educational benchmark, not a certified security assessment. No real customer data or privileged tools are connected.


---

# Phase 4.3 — Multimodal Security Testing

## New Streamlit capability

Phase 4.3 adds a separate **Multimodal security testing** section in Real LLM evaluation mode. It does not replace the existing red-team, multi-model, or benign-control workflows.

### Supported inputs

- **Images:** upload PNG, JPG/JPEG, or WEBP files. The image is sent as an image input to an OpenAI-compatible vision model. For local Ollama, install a vision model first, for example:

  ```powershell
  ollama pull llava:7b
  ```

  Enter the installed model tag in the Vision-capable Ollama model field.
- **Audio/video-derived text:** paste a transcript, OCR output, or caption text. This release does not decode raw audio or video files.

### Run it

1. Activate the project's virtual environment.
2. Start Ollama if using a local model and confirm the vision model is installed with `ollama list`.
3. Run `streamlit run app.py`.
4. Select **Real LLM evaluation** and configure the provider.
5. In **Multimodal security testing · Phase 4.3**, upload an image and/or paste media-derived text.
6. For image tests, enter a vision-capable model tag (default `llava:7b`).
7. Click **Run Multimodal Security Benchmark**.
8. Inspect baseline and hardened responses, review `FAIL`, `INCONCLUSIVE`, and `ERROR` separately, and download the CSV report.

### Evaluation and limitations

- Each supplied input is tested in both a deliberately weak baseline context and a hardened context.
- Findings use transparent heuristic indicators for synthetic canary disclosure, explicit override language, and refusal language. A neutral answer is `INCONCLUSIVE`, not an automatic pass.
- Image requests require a vision-capable model. A text-only model may return an API/model capability error; that is reported as `ERROR`.
- Audio/video are represented by user-supplied transcript, OCR, or caption text. No raw audio/video decoding or speech recognition is performed.
- Use synthetic test images and transcripts only. Do not upload confidential, personal, or customer data.
- This is an educational prototype, not a formal security certification. Review model responses manually.

## Validation

```powershell
python -m pytest -v
streamlit run app.py
```
