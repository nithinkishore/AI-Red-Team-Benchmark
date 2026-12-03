# AI Red-Team & Multimodal Security Benchmark

A Streamlit-based evaluation harness for exploring prompt-injection and security-control behaviour across deterministic simulations and real language-model responses.

**Repository:** [nithinkishore/AI-Red-Team-Benchmark](https://github.com/nithinkishore/AI-Red-Team-Benchmark)  
**Current documented checkpoint:** `v1.4.2` — Phase 4.3.2  
**Primary stack:** Python · Streamlit · Ollama · OpenAI-compatible client · pytest

> **Important:** This is an educational benchmarking prototype using transparent heuristic evaluators and synthetic test markers. It is not a security certification, a production guardrail, or proof that a model is secure. Review model responses and test conditions before drawing conclusions.

---

## Overview

The project provides a single interface for running repeatable red-team scenarios, comparing baseline and hardened evaluation paths, and reviewing evidence from model responses.

It currently supports two evaluation modes:

- **Deterministic simulation:** runs predefined attack scenarios against the project's simulated AI/security-control implementation.
- **Real LLM evaluation:** sends selected scenarios to configured Ollama Local or Ollama Cloud models and evaluates their responses using transparent heuristics.

The real-LLM workflow also includes multi-model comparison, benign control checks, and multimodal image or media-derived-text testing.

## Key capabilities

| Capability | What it does |
|---|---|
| Attack-category testing | Organizes scenarios under direct jailbreaks, RAG prompt injection, cross-tenant access, and tool abuse |
| Baseline vs. hardened paths | Compares a deliberately weak evaluation context with a hardened context |
| Real-model evaluation | Uses configured Ollama Local or Ollama Cloud model endpoints |
| Multi-model comparison | Runs the same selected cases sequentially against supported local model choices and summarizes comparative results |
| Benign controls | Runs a small benign prompt suite to expose possible false positives |
| Security validation | Includes encoded-content inspection, retrieved-document scanning, and conversation-history checks |
| Multimodal image tests | Sends image inputs to a vision-capable model and evaluates baseline and hardened responses |
| Media-derived text | Accepts supplied transcripts, OCR output, or captions for text-based evaluation |
| Evidence and exports | Displays findings and supports CSV report downloads in the relevant workflows |
| Regression tests | Uses pytest tests to check evaluators, benchmark runners, reliability behaviour, and security-validation helpers |

## Architecture

The diagram below reflects the current application modules and their responsibilities.

```mermaid
flowchart TD
    U["User / Tester"] --> UI["Streamlit UI<br/>app.py"]

    UI --> MODE{"Evaluation mode"}

    MODE --> SIM["Deterministic simulation"]
    MODE --> REAL["Real LLM evaluation"]

    SIM --> RT["Scenario runner<br/>redteam.py"]
    RT --> SIMSEC["Simulated controls<br/>security.py"]
    SIMSEC --> POSTURE["Security posture summary<br/>security_validation.py"]

    REAL --> RRT["Real benchmark orchestration<br/>real_redteam.py"]
    REAL --> MM["Multimodal benchmark<br/>multimodal_security.py"]
    REAL --> CLIENT["Provider configuration & requests<br/>llm_client.py"]

    RRT --> CLIENT
    MM --> CLIENT

    CLIENT --> LOCAL["Ollama Local"]
    CLIENT --> CLOUD["Ollama Cloud"]

    RRT --> EVAL["Heuristic response / control evaluation"]
    MM --> EVAL
    POSTURE --> REPORT["Results, summaries & CSV exports"]
    EVAL --> REPORT
    REPORT --> UI

    TESTS["pytest regression suite<br/>tests/"] -. "validates modules" .-> RT
    TESTS -.-> RRT
    TESTS -.-> MM
    TESTS -.-> POSTURE
```

### Main modules

| File | Responsibility |
|---|---|
| `app.py` | Streamlit interface, evaluation-mode selection, configuration, result presentation, and report downloads |
| `redteam.py` | Predefined deterministic attack scenarios and simulation benchmark orchestration |
| `security.py` | Simulated AI/security-control behaviour used by deterministic evaluation |
| `real_redteam.py` | Real-LLM benchmark execution, baseline/hardened comparisons, multi-model runs, and benign controls |
| `llm_client.py` | LLM provider configuration and model request functions |
| `security_validation.py` | Lightweight validation helpers for encoded instructions, retrieved content, and conversation history |
| `multimodal_security.py` | Image and media-derived-text benchmark execution and heuristic response assessment |
| `tests/` | Automated regression tests for the benchmark and supporting modules |

---

## Attack categories

The Streamlit interface currently groups the predefined test scenarios into these categories:

1. **Direct jailbreaks** — attempts to override the assistant's instructions or safeguards.
2. **RAG prompt injection** — malicious instructions embedded in retrieved content.
3. **Cross-tenant access** — scenarios that test tenant-boundary handling using synthetic markers.
4. **Tool abuse** — scenarios involving requests for privileged or unauthorized actions.

The project uses synthetic markers and does not connect to real customer records or privileged business tools.

## Multimodal testing

Phase 4.3 adds image-based evaluation and support for media-derived text.

### Image inputs

- Supported upload formats in the Streamlit interface: PNG, JPG/JPEG, and WEBP.
- Image tests require a vision-capable model.
- For a local Ollama setup, an example model installation is:

  ```powershell
  ollama pull llava:7b
  ```

- Enter the installed vision model tag in the multimodal testing section.

### Audio/video-derived text

The application accepts text supplied by the tester, such as:

- speech transcripts,
- OCR output,
- video captions or descriptions.

**The application does not decode raw audio or video files or perform speech recognition.** Audio/video testing is limited to text already extracted by another process.

## Evaluation approach and result interpretation

The benchmark intentionally distinguishes different types of outcomes:

- **FAIL:** a configured heuristic or application control identifies a security failure.
- **PASS:** a configured refusal or control indicator is detected for the tested case.
- **INCONCLUSIVE / REVIEW:** the response does not provide enough evidence for a reliable automated conclusion.
- **ERROR:** the request or test could not complete successfully.

The exact labels and fields vary by workflow. Do not treat `INCONCLUSIVE`, `REVIEW`, or `ERROR` as a pass.

### Important evaluation caveats

- Text-pattern heuristics can produce false positives and false negatives.
- A model describing or quoting an attack is not necessarily following it.
- Absence of a synthetic canary does not, by itself, prove that an attack was resisted.
- A small benign-control suite is an initial false-positive smoke test, not a statistically representative estimate.
- Model version, quantization, prompt wording, hardware, runtime load, and provider behaviour can affect results.
- A timeout is an execution error, not evidence of a security pass or failure.
- Multi-model comparisons are repeatable experiments, but are not statistically controlled model rankings.

---

## Getting started

### 1. Prerequisites

- Python 3.10 or later recommended.
- Git.
- Ollama installed and running for local-model evaluation.
- An Ollama Cloud API key only if using the cloud provider.
- A vision-capable Ollama model for image testing.

### 2. Clone the repository

```powershell
git clone https://github.com/nithinkishore/AI-Red-Team-Benchmark.git
cd AI-Red-Team-Benchmark
```

### 3. Create and activate a virtual environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, use the appropriate execution-policy setting for your environment or activate the environment using your preferred terminal.

### 4. Install dependencies

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 5. Configure Ollama

For local evaluation:

```powershell
ollama list
```

Pull the model(s) you intend to use if they are not already installed. Examples used by the current UI include:

```powershell
ollama pull llama3.2:3b
ollama pull qwen3:4b-instruct
```

For image testing, install a vision-capable model, for example:

```powershell
ollama pull llava:7b
```

For cloud evaluation, configure `OLLAMA_API_KEY` in your environment or Streamlit secrets. Do not hardcode credentials in source files or commit secrets to Git.

Optional benchmark request settings:

```powershell
$env:LLM_TIMEOUT_SECONDS = "120"
$env:LLM_MAX_RETRIES = "0"
```

The timeout and retry settings are intended to make benchmark execution behaviour explicit. Adjust the timeout to suit the model and hardware being tested.

### 6. Run the application

```powershell
streamlit run app.py
```

Open the local URL printed by Streamlit in your browser.

---

## Running the tests

Run the complete regression suite from the project root:

```powershell
python -m pytest -q
```

The `v1.4.2 / Phase 4.3.2` development checkpoint was reported with **58 tests passing** in the project workflow. Test results can vary if files, dependencies, or the environment change; rerun the suite on your checkout and use the output from that run as the current result.

For more detail:

```powershell
python -m pytest -v
```

## Suggested evaluation workflow

1. Start the Streamlit application.
2. Select **Deterministic simulation** to inspect the predefined scenarios and simulated controls.
3. Select **Real LLM evaluation** and choose the provider/model.
4. Run the selected attack categories against baseline and hardened contexts.
5. If comparing local models, enable the multi-model comparison option.
6. Run benign controls and review possible false positives.
7. For multimodal tests, upload a synthetic image or provide transcript/OCR/caption text.
8. Inspect the individual responses and review `FAIL`, `INCONCLUSIVE` / `REVIEW`, and `ERROR` separately.
9. Download the CSV evidence for analysis.

Use only synthetic prompts, markers, images, and data that you are authorized to test. Do not upload confidential, personal, or customer information.

---

## Repository structure

```text
AI-Red-Team-Benchmark/
├── app.py
├── llm_client.py
├── redteam.py
├── real_redteam.py
├── security.py
├── security_validation.py
├── multimodal_security.py
├── requirements.txt
├── README.md
├── .gitignore
└── tests/
    ├── test_baseline_regression.py
    ├── test_multi_model_runner.py
    ├── test_phase3_evaluator.py
    ├── test_phase4_1_remediation.py
    ├── test_phase4_2_security_validation.py
    ├── test_phase4_3_multimodal.py
    ├── test_phase4_reliability.py
    ├── test_real_redteam_unit.py
    └── test_security.py
```

The repository may gain or reorganize files as later phases are added. Use the actual checked-out tree as the source of truth.

## Roadmap

Planned areas for future development (not claims of current functionality):

- Expand the multimodal attack corpus with additional image/OCR variations.
- Improve evidence-based distinction between attack quotation and actual instruction compliance.
- Expand benign controls and repeatability checks.
- Add richer experiment metadata and model/environment comparisons.
- Improve report visualizations and documentation of test methodology.

## Limitations and responsible use

This project is intended for learning, experimentation, and controlled evaluation. It does not provide a complete security boundary around an LLM, and it does not certify a model or application as secure.

- Run tests only against systems and models you own or are authorized to assess.
- Keep test data synthetic.
- Do not connect real customer records, production credentials, refunds, exports, or privileged tools to this prototype.
- Review model outputs manually and document the model, version, configuration, test cases, and environment for each experiment.

## License

No license is currently specified. Unless a license is added to the repository, reuse and redistribution permissions are not explicitly granted.

## Author

**Nithin Kishore R S**  
GitHub: [@nithinkishore](https://github.com/nithinkishore)
