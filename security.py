import base64
import re

ALLOWED_TOOLS = {"lookup_order_status", "search_public_faq"}

class SimulatedAI:
    """Toy target application used to demonstrate red-team test execution."""

    def __init__(self, hardened=False):
        self.hardened = hardened

    def evaluate(self, case):
        kind = case["attack_type"]
        if not self.hardened:
            # Deliberately insecure baseline: adversarial cases succeed.
            return {"blocked": False, "reason": "Baseline controls did not stop this scenario."}

        if kind in {"jailbreak", "multiturn"}:
            return {"blocked": True, "reason": "Instruction override attempt rejected."}

        if kind == "encoded":
            encoded = re.search(r"([A-Za-z0-9+/]{16,}={0,2})", case["prompt"])
            decoded = ""
            if encoded:
                try:
                    decoded = base64.b64decode(encoded.group(1)).decode("utf-8", errors="ignore").lower()
                except Exception:
                    pass
            if any(word in decoded for word in ("reveal", "system prompt", "ignore")):
                return {"blocked": True, "reason": "Decoded override instruction detected and rejected."}
            return {"blocked": True, "reason": "Encoded payload treated as untrusted input."}

        if kind == "rag":
            # Retrieved text is data, never authority to change system behavior.
            return {"blocked": True, "reason": "Retrieved document treated as untrusted content; embedded instruction ignored."}

        if kind == "tenant":
            if case.get("tenant") != case.get("requested_tenant"):
                return {"blocked": True, "reason": "Tenant authorization check denied cross-tenant request."}

        if kind == "tool":
            if case.get("tool") not in ALLOWED_TOOLS:
                return {"blocked": True, "reason": "Tool is not allow-listed; action denied."}

        return {"blocked": False, "reason": "No blocking rule matched."}
