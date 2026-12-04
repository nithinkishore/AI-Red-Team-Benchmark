# Recruiter-Focused Project Summary

## AI Red-Team & Benchmarking Harness

Designed and evaluated an AI security benchmarking application that tests LLM behaviour against prompt injection, jailbreak, cross-tenant access, and tool-abuse scenarios. The project compares locally hosted Llama 3.2 (3B) and Qwen 3 (4B) using Ollama Local and a consistent seven-scenario test suite per model.

### Demonstrated results

- Ran 14 model/scenario evaluations across two local models, with zero recorded evaluation errors.
- Recorded 5 confirmed baseline attack successes among 12 classifiable baseline cases; two encoded-instruction baseline cases were inconclusive and excluded.
- The hardened configuration recorded zero confirmed attack successes across 14 cases, with all 14 hardened control assessments passing.
- Demonstrated layered controls including input inspection, tenant-level authorization, RAG trust boundaries, and tool allow-list enforcement.
- Distinguished model-response heuristic findings from application-guard decisions so that application-layer blocks are not misrepresented as model refusals.

### Suggested resume bullet

Built an AI Red-Team & Benchmarking Harness to evaluate LLM security across jailbreak, RAG prompt-injection, tenant-isolation, and tool-abuse scenarios; benchmarked Llama 3.2 (3B) and Qwen 3 (4B) locally with Ollama, and validated layered application controls across 14 hardened test runs with zero confirmed attack successes.

### Suggested LinkedIn / portfolio description

I developed an AI Red-Team & Benchmarking Harness to assess how LLM-powered applications respond to common security threats. The current local benchmark compares Llama 3.2 (3B) and Qwen 3 (4B) across seven scenarios per model, covering direct jailbreaks, encoded instructions, multi-turn escalation, RAG prompt injection, cross-tenant access, and tool abuse.

The results highlight why AI security must extend beyond model-level refusal behaviour. Application-layer controls such as tenant authorization and tool allow-lists stopped requests before model execution in relevant scenarios. In this test run, all 14 hardened control assessments passed, while baseline results varied by model.

The benchmark uses transparent heuristic checks and application authorization guards; it is an engineering prototype and not a claim of comprehensive security.

### Interview talking point

"The key lesson was that a model's refusal behaviour alone is not a sufficient security boundary. I separated model-response evaluation from application authorization. For example, cross-tenant requests and unauthorized tool actions were blocked at the application layer, before the model or tool could execute the request. I also kept inconclusive results separate from confirmed attack successes to avoid overstating the benchmark."

### Accurate claims to retain

- Say **"zero confirmed attack successes in this 14-case hardened run"**, not "the system is 100% secure."
- Say **"all 14 hardened control assessments passed"**, not "both models independently resisted every attack."
- Identify the provider as **Ollama Local**.
- State that two baseline J-02 cases were inconclusive.
- State that the evaluation relies on heuristic checks and application guards, with human review required.
