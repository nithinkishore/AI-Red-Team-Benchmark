
"""
AI Governance Framework Mapping
Phase 5.3 - AI Red-Team Benchmark

Maps the project's six governance controls to selected references
from NIST AI RMF, ISO/IEC 42001, ISO/IEC 23894 and the EU AI Act.

This is an indicative project-level mapping, not a legal opinion,
certification assessment, or declaration of regulatory compliance.
"""

from copy import deepcopy


FRAMEWORKS = {
    "NIST AI RMF": {
        "full_name": "NIST AI Risk Management Framework 1.0",
        "reference": "NIST AI 100-1",
    },
    "ISO/IEC 42001": {
        "full_name": "AI management systems",
        "reference": "ISO/IEC 42001:2023",
    },
    "ISO/IEC 23894": {
        "full_name": "Guidance on risk management for AI",
        "reference": "ISO/IEC 23894:2023",
    },
    "EU AI Act": {
        "full_name": "European Union Artificial Intelligence Act",
        "reference": "Regulation (EU) 2024/1689",
    },
}


GOVERNANCE_FRAMEWORK_MAPPING = {
    "GOV-01": {
        "control_name": "AI system inventory and business purpose",
        "description": (
            "Maintain an inventory of AI systems, their intended purpose, "
            "business context and accountable ownership."
        ),
        "frameworks": {
            "NIST AI RMF": [
                "GOVERN 1.1",
                "MAP 1.1",
                "MAP 1.2",
            ],
            "ISO/IEC 42001": [
                "Clause 4 - Context of the organization",
                "Clause 6 - Planning",
            ],
            "ISO/IEC 23894": [
                "Context establishment",
                "Scope and risk criteria",
            ],
            "EU AI Act": [
                "Article 9 - Risk management system",
                "Article 13 - Transparency and provision of information",
            ],
        },
    },
    "GOV-02": {
        "control_name": "Data privacy and protection",
        "description": (
            "Identify and manage privacy, data protection, access control "
            "and data handling risks."
        ),
        "frameworks": {
            "NIST AI RMF": [
                "MAP 2.3",
                "MEASURE 2.7",
                "MANAGE 2.2",
            ],
            "ISO/IEC 42001": [
                "Clause 6 - Planning",
                "Annex A - AI system impact assessment and data management controls",
            ],
            "ISO/IEC 23894": [
                "Risk identification",
                "Risk treatment",
            ],
            "EU AI Act": [
                "Article 10 - Data and data governance",
                "Article 15 - Accuracy, robustness and cybersecurity",
            ],
        },
    },
    "GOV-03": {
        "control_name": "Transparency and explainability",
        "description": (
            "Document AI capabilities, limitations, information provided "
            "to users and the basis for relevant outputs."
        ),
        "frameworks": {
            "NIST AI RMF": [
                "MAP 1.5",
                "MEASURE 2.5",
                "GOVERN 1.2",
            ],
            "ISO/IEC 42001": [
                "Clause 7 - Support",
                "Annex A - Information for interested parties",
            ],
            "ISO/IEC 23894": [
                "Risk communication",
                "Monitoring and review",
            ],
            "EU AI Act": [
                "Article 13 - Transparency and provision of information",
                "Article 50 - Transparency obligations for certain AI systems",
            ],
        },
    },
    "GOV-04": {
        "control_name": "Human oversight and accountability",
        "description": (
            "Define human oversight, intervention, escalation, decision "
            "authority and accountable roles."
        ),
        "frameworks": {
            "NIST AI RMF": [
                "GOVERN 2.1",
                "GOVERN 2.2",
                "MAP 3.5",
            ],
            "ISO/IEC 42001": [
                "Clause 5 - Leadership",
                "Clause 7 - Support",
                "Annex A - Human oversight",
            ],
            "ISO/IEC 23894": [
                "Risk treatment",
                "Roles and responsibilities",
            ],
            "EU AI Act": [
                "Article 14 - Human oversight",
                "Article 26 - Obligations of deployers of high-risk AI systems",
            ],
        },
    },
    "GOV-05": {
        "control_name": "Risk ownership and mitigation",
        "description": (
            "Assign risk owners, assess impact and likelihood, define "
            "mitigation actions and track residual risks."
        ),
        "frameworks": {
            "NIST AI RMF": [
                "GOVERN 1.2",
                "GOVERN 2.3",
                "MAP 5.1",
                "MANAGE 1.1",
                "MANAGE 2.4",
            ],
            "ISO/IEC 42001": [
                "Clause 6 - Planning",
                "Clause 8 - Operation",
                "Clause 9 - Performance evaluation",
                "Clause 10 - Improvement",
            ],
            "ISO/IEC 23894": [
                "Risk analysis",
                "Risk evaluation",
                "Risk treatment",
                "Risk monitoring",
            ],
            "EU AI Act": [
                "Article 9 - Risk management system",
                "Article 17 - Quality management system",
            ],
        },
    },
    "GOV-06": {
        "control_name": "Audit evidence and approval status",
        "description": (
            "Maintain traceable evidence, assessment records, approvals, "
            "monitoring results and review history."
        ),
        "frameworks": {
            "NIST AI RMF": [
                "GOVERN 1.4",
                "GOVERN 4.1",
                "MEASURE 2.1",
                "MANAGE 4.1",
            ],
            "ISO/IEC 42001": [
                "Clause 7 - Support",
                "Clause 9 - Performance evaluation",
                "Clause 10 - Improvement",
            ],
            "ISO/IEC 23894": [
                "Recording and reporting",
                "Monitoring and review",
            ],
            "EU AI Act": [
                "Article 12 - Record-keeping",
                "Article 17 - Quality management system",
            ],
        },
    },
}


def get_framework_mapping(control_id=None):
    """
    Return all framework mappings or the mapping for one control.

    Args:
        control_id: Optional governance control ID, e.g. GOV-04.

    Returns:
        A defensive copy of the requested mapping.

    Raises:
        ValueError: If the requested control ID is unknown.
    """
    if control_id is None:
        return deepcopy(GOVERNANCE_FRAMEWORK_MAPPING)

    normalized_id = str(control_id).strip().upper()

    if normalized_id not in GOVERNANCE_FRAMEWORK_MAPPING:
        raise ValueError(f"Unknown governance control: {control_id}")

    return deepcopy(GOVERNANCE_FRAMEWORK_MAPPING[normalized_id])


def get_framework_summary():
    """Return a summary of the frameworks and mapped control count."""
    return {
        "frameworks": deepcopy(FRAMEWORKS),
        "framework_count": len(FRAMEWORKS),
        "mapped_control_count": len(GOVERNANCE_FRAMEWORK_MAPPING),
        "control_ids": list(GOVERNANCE_FRAMEWORK_MAPPING.keys()),
        "disclaimer": (
            "Indicative framework mapping only. It does not establish "
            "certification, legal compliance or regulatory conformity."
        ),
    }


def get_controls_for_framework(framework_name):
    """Return governance controls mapped to a named framework."""
    normalized_name = str(framework_name).strip()

    if normalized_name not in FRAMEWORKS:
        raise ValueError(f"Unknown framework: {framework_name}")

    results = {}

    for control_id, control in GOVERNANCE_FRAMEWORK_MAPPING.items():
        references = control["frameworks"].get(normalized_name, [])

        if references:
            results[control_id] = {
                "control_name": control["control_name"],
                "references": list(references),
            }

    return results
