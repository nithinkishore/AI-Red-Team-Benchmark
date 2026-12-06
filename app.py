import pandas as pd
import streamlit as st

from executive_reporting import (
    build_portfolio_executive_report,
    export_portfolio_pdf,
)
from governance_framework_mapping import (
    get_framework_summary,
    get_framework_mapping,
    get_controls_for_framework,
)
from llm_client import get_config, get_provider_status
from redteam import run_benchmark, summarize_results
from security_validation import summarize_security_posture
from multimodal_security import run_multimodal_benchmark
from risk_scoring import calculate_risk_score
from risk_store import initialize_database, save_benchmark_run, get_recent_runs, get_run_results, save_multi_model_comparison
from risk_analytics import history_to_dataframe, filter_history, risk_level_counts, risk_score_trend
from governance_engine import get_governance_controls, assess_governance
from governance_store import (
    initialize_governance_database,
    register_ai_system,
    get_ai_systems,
    save_governance_assessment,
    get_governance_assessments,
    add_governance_risk,
    get_governance_risks,
    update_governance_risk_status,
)
from governance_analytics import (
    get_governance_dashboard_metrics,
    get_governance_risk_distribution,
    get_control_failure_summary,
    get_governance_assessment_report,
    get_governance_risk_metrics,
)
from real_redteam import (
    run_llm_benchmark, summarize_llm_results, run_multi_model_benchmark,
    run_benign_control_suite, summarize_benign_results,
)

st.set_page_config(page_title="AI Red-Team Benchmark", page_icon="🛡️", layout="wide")
st.title("🛡️ AI Red-Team & Benchmarking Harness")
st.caption("Compare deterministic security-control simulation with real LLM response evaluation.")

# Phase 4.4.1: initialize local, file-backed SQLite history. The database is git-ignored.
initialize_database()
# Governance records use separate tables from security benchmark history.
initialize_governance_database()

CATEGORIES = ["Direct jailbreaks", "RAG prompt injection", "Cross-tenant access", "Tool abuse"]

# ============================================================
# AI GOVERNANCE WORKSPACE
# Separate from the AI security benchmark risk dashboard
# ============================================================

with st.expander("🏛️ AI Governance & Risk Management Workspace", expanded=False):

    st.caption(
        "Register AI systems, assess governance controls, record evidence, "
        "and monitor governance maturity independently of security risk scores."
    )

    tab_assess, tab_dashboard, tab_register, tab_frameworks = st.tabs(
    [
        "New Governance Assessment",
        "Governance Dashboard",
        "Governance Risk Register",
        "Framework Mapping",
    ]
    )

    with tab_assess:
        st.subheader("1. Register or select an AI system")

        with st.form("governance_system_registration"):
            system_name = st.text_input(
                "AI system name",
                placeholder="Example: Customer Support AI Assistant"
            )
            business_purpose = st.text_area(
                "Business purpose",
                placeholder="Describe the intended use and business value."
            )

            register_clicked = st.form_submit_button(
                "Register AI System",
                type="primary"
            )

        if register_clicked:
            try:
                if not system_name.strip() or not business_purpose.strip():
                    st.error("Please enter both the system name and business purpose.")
                else:
                    new_system_id = register_ai_system(
                        system_name,
                        business_purpose
                    )
                    st.session_state["governance_system_id"] = new_system_id
                    st.session_state["governance_system_name"] = system_name.strip()
                    st.success("AI system registered successfully.")
                    st.caption(f"System ID: {new_system_id}")
            except Exception as exc:
                st.error(f"Could not register AI system: {exc}")

        active_system_id = st.session_state.get("governance_system_id")
        # Load all previously registered AI systems
        registered_systems = get_ai_systems()

        if registered_systems:
            system_options = {
                f"{system['system_name']} ({system['system_id'][:8]})": system
                for system in registered_systems
            }

            system_labels = list(system_options.keys())

            saved_system_id = st.session_state.get("governance_system_id")

            default_index = next(
                (
                    i for i, label in enumerate(system_labels)
                    if system_options[label]["system_id"] == saved_system_id
                ),
                0
            )

            selected_system_label = st.selectbox(
                "Select an existing AI system",
                system_labels,
                index=default_index,
                key="governance_existing_system_selector",
            )

            selected_system = system_options[selected_system_label]

            active_system_id = selected_system["system_id"]
            active_system_name = selected_system["system_name"]
            active_business_purpose = selected_system["business_purpose"]

            st.session_state["governance_system_id"] = active_system_id
            st.session_state["governance_system_name"] = active_system_name

        else:
            active_system_id = None
            active_system_name = None
            active_business_purpose = None

        if active_system_id:
            st.info(f"Selected AI system: {active_system_name}")

            st.divider()
            st.subheader("2. Complete the governance control assessment")

            controls = get_governance_controls()
            control_responses = []

            with st.form("governance_control_assessment"):
                for control in controls:
                    st.markdown(
                        f"**{control['id']} — {control['title']}**"
                    )
                    st.caption(
                        f"{control['domain']} · {control['description']}"
                    )

                    status = st.selectbox(
                        "Assessment status",
                        ["PASS", "FAIL", "NOT_APPLICABLE"],
                        key=f"governance_status_{control['id']}"
                    )

                    comments = st.text_area(
                        "Comments / observations",
                        key=f"governance_comments_{control['id']}",
                        height=70
                    )

                    evidence = st.text_input(
                        "Evidence reference",
                        key=f"governance_evidence_{control['id']}",
                        placeholder="Document name, URL, ticket, or evidence reference"
                    )

                    control_responses.append({
                        "control_id": control["id"],
                        "status": status,
                        "comments": comments,
                        "evidence": evidence,
                    })

                    st.divider()

                submit_assessment = st.form_submit_button(
                    "Save Governance Assessment",
                    type="primary",
                    use_container_width=True
                )

            if submit_assessment:
                try:
                    assessment = assess_governance(
                        system_name=active_system_name,
                        business_purpose=active_business_purpose,
                        control_responses=control_responses,
                    )

                    assessment_id = save_governance_assessment(
                        active_system_id,
                        assessment
                    )

                    st.session_state["latest_governance_assessment_id"] = assessment_id

                    st.success("Governance assessment saved successfully.")

                    score_col1, score_col2, score_col3 = st.columns(3)
                    score_col1.metric(
                        "Governance maturity",
                        f"{assessment['maturity_score']:.1f}/5"
                    )
                    score_col2.metric(
                        "Governance risk",
                        assessment["risk_level"]
                    )
                    score_col3.metric(
                        "Failed controls",
                        assessment["failed_controls"]
                    )

                    st.caption(
                        f"Passed: {assessment['passed_controls']} · "
                        f"Failed: {assessment['failed_controls']} · "
                        f"Not applicable: {assessment['not_applicable_controls']}"
                    )

                    st.dataframe(
                        pd.DataFrame(assessment["control_results"]),
                        use_container_width=True,
                        hide_index=True
                    )

                except Exception as exc:
                    st.error(f"Assessment could not be saved: {exc}")

        else:
            st.info("Register an AI system above to begin its governance assessment.")

    with tab_dashboard:
        st.subheader("Governance performance overview")

        try:
            metrics = get_governance_dashboard_metrics()

            if metrics["total_assessments"] == 0:
                st.info("No governance assessments are available yet.")
            else:
                d1, d2, d3, d4 = st.columns(4)

                d1.metric("Assessments", metrics["total_assessments"])
                d2.metric("AI systems assessed", metrics["systems_assessed"])
                d3.metric(
                    "Average maturity",
                    f"{metrics['average_maturity']:.2f}/5"
                )
                d4.metric("Failed controls", metrics["failed_controls"])
                
                st.markdown("### Governance Risk Overview")

                risk_metrics = get_governance_risk_metrics()

                r1, r2, r3, r4 = st.columns(4)

                r1.metric(
                    "Total Risks",
                    risk_metrics["total_risks"]
                )
                r2.metric(
                    "Active Risks",
                    risk_metrics["active_risks"]
                )
                r3.metric(
                    "Critical Open Risks",
                    risk_metrics["critical_open_risks"]
                )
                r4.metric(
                    "High Open Risks",
                    risk_metrics["high_open_risks"]
                )


                st.markdown("### Risk Status and Severity Distribution")

                status_data = risk_metrics["status_distribution"]
                severity_data = risk_metrics["severity_distribution"]

                chart_col1, chart_col2 = st.columns(2)

                with chart_col1:
                    st.markdown("**Risk Status Distribution**")

                    if status_data:
                        status_df = pd.DataFrame(
                            list(status_data.items()),
                            columns=["Status", "Count"]
                        ).set_index("Status")

                        st.bar_chart(status_df)
                    else:
                        st.info("No governance risks recorded.")

                with chart_col2:
                    st.markdown("**Risk Severity Distribution**")

                    if severity_data:
                        severity_df = pd.DataFrame(
                            list(severity_data.items()),
                            columns=["Severity", "Count"]
                        ).set_index("Severity")

                        st.bar_chart(severity_df)
                    else:
                        st.info("No governance risks recorded.")



                st.markdown("**Governance risk distribution**")

                risk_distribution = get_governance_risk_distribution()

                if risk_distribution:
                    risk_df = pd.DataFrame(
                        list(risk_distribution.items()),
                        columns=["Risk level", "Assessments"]
                    ).set_index("Risk level")

                    st.bar_chart(risk_df)

                st.markdown("**Most frequently failed governance controls**")

                failures = get_control_failure_summary()

                if failures:
                    st.dataframe(
                        pd.DataFrame(failures),
                        use_container_width=True,
                        hide_index=True
                    )
                else:
                    st.info("No failed governance controls have been recorded.")

                st.markdown("**Assessment history**")

                assessments = get_governance_assessments(limit=100)

                history_df = pd.DataFrame(assessments)

                if not history_df.empty:
                    display_columns = [
                        "assessment_id",
                        "system_name",
                        "assessed_at",
                        "maturity_score",
                        "risk_level",
                        "passed_controls",
                        "failed_controls",
                        "not_applicable_controls",
                    ]

                    st.dataframe(
                        history_df[display_columns],
                        use_container_width=True,
                        hide_index=True
                    )

                    assessment_options = {
                        f"{row['system_name']} · {row['assessed_at']} · "
                        f"{row['assessment_id'][:8]}": row["assessment_id"]
                        for row in assessments
                    }

                    selected_report = st.selectbox(
                        "Select an assessment report",
                        list(assessment_options.keys()),
                        key="governance_report_selector"
                    )

                    if selected_report:
                        report = get_governance_assessment_report(
                            assessment_options[selected_report]
                        )

                        if report:
                            st.markdown("**Selected assessment details**")
                            st.json(report)

                            report_df = pd.DataFrame(
                                report["failed_control_details"]
                            )

                            if not report_df.empty:
                                st.markdown("**Failed control details**")
                                st.dataframe(
                                    report_df,
                                    use_container_width=True,
                                    hide_index=True
                                )

                            st.download_button(
                                "⬇ Download governance report (JSON)",
                                data=__import__("json").dumps(
                                    report, indent=2, default=str
                                ),
                                file_name="ai_governance_assessment.json",
                                mime="application/json",
                                key="download_governance_report",
                            )

                            st.divider()
                            st.markdown("**Portfolio-level executive reporting**")
                            st.caption(
                                "Generate a consolidated PDF covering recorded "
                                "AI governance assessments and portfolio risks."
                            )

                            portfolio_report = build_portfolio_executive_report(
                                limit=1000
                            )

                            if portfolio_report.get("total_assessments", 0) > 0:
                                portfolio_pdf = export_portfolio_pdf(
                                    portfolio_report
                                )

                                st.download_button(
                                    "⬇ Download Portfolio Executive Report (PDF)",
                                    data=portfolio_pdf,
                                    file_name="ai_governance_portfolio_executive_report.pdf",
                                    mime="application/pdf",
                                    key="download_governance_portfolio_pdf",
                                )
                            else:
                                st.info(
                                    "No governance assessments are available "
                                    "for the portfolio report."
                                )


        except Exception as exc:
            st.error(f"Could not load governance dashboard: {exc}")

    with tab_register:
        st.subheader("Governance Risk Register")
        st.caption("Track governance risks, accountable owners, mitigation actions and lifecycle status. These records are separate from application security benchmark scores.")

        assessments_for_risks = get_governance_assessments(limit=500)
        if not assessments_for_risks:
            st.info("Save a governance assessment first. Risks are linked to an assessment and its AI system.")
        else:
            assessment_labels = {
                f"{row['system_name']} · {row['assessed_at']} · {row['assessment_id'][:8]}": row['assessment_id']
                for row in assessments_for_risks
            }
            selected_assessment_label = st.selectbox(
                "Select an assessment / AI system", list(assessment_labels),
                key="governance_risk_assessment_selector"
            )
            selected_assessment_id = assessment_labels[selected_assessment_label]

            with st.expander("＋ Add a governance risk", expanded=True):
                with st.form("add_governance_risk_form"):
                    risk_description = st.text_area("Risk description", placeholder="Describe the governance risk and its potential impact.")
                    rc1, rc2 = st.columns(2)
                    with rc1:
                        risk_category = st.selectbox("Risk category", [
                            "AI governance", "Data privacy", "Transparency and explainability",
                            "Human oversight", "Risk management", "Audit and documentation",
                            "Third-party and model risk"
                        ])
                        risk_severity = st.selectbox("Severity", ["LOW", "MEDIUM", "HIGH", "CRITICAL"], index=1)
                        risk_owner = st.text_input("Risk owner")
                    with rc2:
                        target_date = st.date_input("Target mitigation date", value=None)
                        evidence_reference = st.text_input("Evidence reference", placeholder="Document, ticket, URL or control ID")
                    mitigation_plan = st.text_area("Mitigation action / plan")
                    add_risk_clicked = st.form_submit_button("Save governance risk", type="primary")
                if add_risk_clicked:
                    try:
                        if not risk_description.strip() or not risk_owner.strip() or not mitigation_plan.strip():
                            st.error("Enter the risk description, owner and mitigation plan.")
                        else:
                            add_governance_risk(
                                selected_assessment_id, risk_description, risk_owner, mitigation_plan,
                                category=risk_category, severity=risk_severity,
                                target_date=target_date.isoformat() if target_date else "",
                                evidence_reference=evidence_reference,
                            )
                            st.success("Governance risk saved.")
                            st.rerun()
                    except Exception as exc:
                        st.error(f"Could not save governance risk: {exc}")

            risks = get_governance_risks(selected_assessment_id)
            if risks:
                st.markdown("**Risk register overview**")
                summary_cols = st.columns(4)
                summary_cols[0].metric("Total risks", len(risks))
                summary_cols[1].metric("Critical", sum(r.get("severity") == "CRITICAL" for r in risks))
                summary_cols[2].metric("High", sum(r.get("severity") == "HIGH" for r in risks))
                summary_cols[3].metric("Open / in progress", sum(r.get("status") in {"OPEN", "IN_PROGRESS"} for r in risks))

                register_df = pd.DataFrame(risks)
                visible_cols = [c for c in ["risk_id", "risk_description", "category", "severity", "risk_owner", "status", "target_date", "mitigation_plan"] if c in register_df.columns]
                st.dataframe(register_df[visible_cols], use_container_width=True, hide_index=True)

                risk_options = {
                    f"{r.get('severity', 'MEDIUM')} · {r['risk_description'][:85]} · {r['risk_id'][:8]}": r
                    for r in risks
                }
                selected_risk_label = st.selectbox("Select an existing risk", list(risk_options), key="governance_risk_detail_selector")
                selected_risk = risk_options[selected_risk_label]
                with st.container(border=True):
                    st.markdown(f"**{selected_risk['risk_description']}**")
                    st.write(f"Category: {selected_risk.get('category') or 'Not specified'} · Severity: {selected_risk.get('severity', 'MEDIUM')} · Owner: {selected_risk.get('risk_owner') or 'Unassigned'}")
                    st.write(f"Mitigation plan: {selected_risk.get('mitigation_plan') or 'Not recorded'}")
                    st.write(f"Evidence: {selected_risk.get('evidence_reference') or 'Not provided'} · Target date: {selected_risk.get('target_date') or 'Not set'}")
                    with st.form("update_governance_risk_status_form"):
                        new_status = st.selectbox("Update risk status", ["OPEN", "IN_PROGRESS", "MITIGATED", "ACCEPTED", "CLOSED"], index=["OPEN", "IN_PROGRESS", "MITIGATED", "ACCEPTED", "CLOSED"].index(selected_risk.get("status", "OPEN")))
                        update_status_clicked = st.form_submit_button("Update risk status")
                    if update_status_clicked:
                        try:
                            update_governance_risk_status(selected_risk["risk_id"], new_status)
                            st.success("Risk status updated.")
                            st.rerun()
                        except Exception as exc:
                            st.error(f"Could not update risk status: {exc}")
            else:
                st.info("No risks have been recorded for this assessment yet. Use 'Add a governance risk' above.")

        st.caption(
            "Maturity scoring and governance risk thresholds are project-defined "
            "screening metrics, not regulatory ratings or certification results. "
            "Framework references do not establish formal compliance."
        )

    with tab_frameworks:
        st.subheader("AI Governance Framework Mapping")

        summary = get_framework_summary()

        st.caption(
            "Explore indicative mappings between the project's governance "
            "controls and recognised AI governance frameworks."
        )

        c1, c2 = st.columns(2)
        c1.metric("Frameworks mapped", summary["framework_count"])
        c2.metric("Governance controls mapped", summary["mapped_control_count"])

        framework_options = list(summary["frameworks"].keys())

        selected_framework = st.selectbox(
            "Select a framework",
            framework_options,
            key="governance_framework_selector",
        )

        framework_info = summary["frameworks"][selected_framework]

        st.markdown(f"**{framework_info['full_name']}**")
        st.caption(f"Reference: {framework_info['reference']}")

        mapped_controls = get_controls_for_framework(selected_framework)

        st.markdown("### Mapped governance controls")

        for control_id, details in mapped_controls.items():
            with st.expander(
                f"{control_id} — {details['control_name']}"
            ):
                st.write("**Framework references**")
                for reference in details["references"]:
                    st.markdown(f"- {reference}")

                control_mapping = get_framework_mapping(control_id)
                st.write(control_mapping["description"])

        st.divider()
        st.caption(summary["disclaimer"])

with st.expander("📊 Risk dashboard · Historical benchmark runs", expanded=False):
    try:
        history = get_recent_runs(limit=500)
        if not history:
            st.info("No saved benchmark runs yet. Complete a benchmark to populate the dashboard.")
        else:
            all_history_df = history_to_dataframe(history)
            f1, f2, f3 = st.columns(3)
            with f1:
                provider_options = sorted(all_history_df["Provider"].dropna().unique().tolist())
                selected_providers = st.multiselect("Provider filter", provider_options, default=provider_options,
                                                    key="history_provider_filter")
            with f2:
                model_options = sorted(all_history_df["Model"].dropna().unique().tolist())
                selected_models = st.multiselect("Model filter", model_options, default=model_options,
                                                  key="history_model_filter")
            with f3:
                mode_options = sorted(all_history_df["Mode"].dropna().unique().tolist())
                selected_modes = st.multiselect("Evaluation mode filter", mode_options, default=mode_options,
                                                 key="history_mode_filter")

            history_df = filter_history(
                all_history_df,
                providers=selected_providers,
                models=selected_models,
                modes=selected_modes,
            )
            if history_df.empty:
                st.warning("No benchmark runs match the selected filters. Adjust the filters to view history.")
            else:
                latest = history_df.iloc[0]
                assessed = history_df["Risk score"].dropna()
                d1, d2, d3, d4 = st.columns(4)
                d1.metric("Filtered runs", len(history_df))
                d2.metric("Latest risk score", f"{latest['Risk score']:.2f}" if pd.notna(latest["Risk score"]) else "N/A")
                d3.metric("Latest risk level", latest["Risk level"])
                d4.metric("Average risk score", f"{assessed.mean():.2f}" if not assessed.empty else "N/A")

                chart_col1, chart_col2 = st.columns(2)
                with chart_col1:
                    st.markdown("**Historical risk-score trend**")
                    trend = risk_score_trend(history_df)
                    if trend.empty:
                        st.info("No assessed risk scores are available for the selected runs.")
                    else:
                        st.line_chart(trend, y="Risk score", use_container_width=True)
                with chart_col2:
                    st.markdown("**Risk-level distribution**")
                    st.bar_chart(risk_level_counts(history_df), y="Runs", use_container_width=True)

                display_df = history_df.copy()
                display_df["Run date (UTC)"] = display_df["Run date (UTC)"].dt.strftime("%Y-%m-%d %H:%M:%S")
                st.markdown("**Benchmark run history**")
                st.dataframe(display_df, use_container_width=True, hide_index=True)
                st.download_button(
                    "⬇ Download filtered run history (CSV)",
                    display_df.to_csv(index=False).encode("utf-8"),
                    file_name="redteam_filtered_run_history.csv", mime="text/csv",
                    key="download_run_history",
                )

                run_labels = {
                    row["Run ID"]: (
                        f"{row['Run date (UTC)'].strftime('%Y-%m-%d %H:%M:%S') if pd.notna(row['Run date (UTC)']) else 'Unknown date'}"
                        f" · {row['Model']} · {row['Risk level']} · {row['Run ID'][:8]}"
                    )
                    for _, row in history_df.iterrows()
                }
                selected_run_id = st.selectbox(
                    "Inspect a historical benchmark run", list(run_labels),
                    format_func=lambda run_id: run_labels[run_id],
                    key="history_run_detail_select",
                )
                if selected_run_id:
                    try:
                        stored_results = get_run_results(selected_run_id)
                        st.caption(f"Run ID: {selected_run_id} · Stored test results: {len(stored_results)}")
                        if stored_results:
                            with st.expander("View stored test results", expanded=False):
                                st.dataframe(pd.DataFrame(stored_results), use_container_width=True, hide_index=True)
                            detail_risk = calculate_risk_score(stored_results)
                            findings = detail_risk.get("findings", [])
                            st.markdown("**Risk assessment coverage**")
                            r1, r2, r3, r4 = st.columns(4)
                            r1.metric("Evaluated tests", detail_risk["evaluated_tests"])
                            r2.metric("Error records", detail_risk["excluded_errors"])
                            r3.metric("Inconclusive records", detail_risk["excluded_inconclusive"])
                            r4.metric("Confirmed findings", detail_risk["total_findings"])
                            st.markdown("**Confirmed risk findings**")
                            if findings:
                                st.dataframe(pd.DataFrame(findings), use_container_width=True, hide_index=True)
                            else:
                                st.success("No confirmed risk findings were recorded for this run.")
                        else:
                            st.info("This run has no stored result rows.")
                    except Exception as detail_exc:
                        st.error(f"Could not load the selected run details: {detail_exc}")
    except Exception as exc:
        st.error(f"Could not load benchmark history: {exc}")

with st.sidebar:
    st.header("Test configuration")
    mode = st.radio("Evaluation mode", ["Deterministic simulation", "Real LLM evaluation"], index=0)
    run_all = st.checkbox("Run all attack categories", value=True)
    selected = st.multiselect("Attack categories", CATEGORIES, default=CATEGORIES)

    config = None
    compare_models = False
    if mode == "Real LLM evaluation":
        st.divider()
        st.subheader("LLM provider")
        provider_label = st.selectbox("Provider", ["Ollama Local", "Ollama Cloud"], index=0)
        provider = "local" if provider_label == "Ollama Local" else "cloud"
        model_options = ["llama3.2:3b", "qwen3:4b-instruct"] if provider == "local" else ["deepseek-v4.1-flash"]
        model_default = "llama3.2:3b" if provider == "local" else "deepseek-v4.1-flash"
        if provider == "local":
            compare_models = st.checkbox(
                "Compare Llama 3.2 and Qwen3",
                value=False,
                help="Run the same seven attack scenarios against both local models.",
            )
        if compare_models:
            model = model_default
            st.info("Multi-model mode will run Llama 3.2:3b and Qwen3:4b-instruct sequentially.")
        else:
            model = st.selectbox("Model", model_options, index=model_options.index(model_default))
        try:
            config = get_config(provider_override=provider, model_override=model)
            status = get_provider_status(config)
            st.success(f"Configured: {status['provider']} · {status['model']}")
            st.caption(
                f"Request timeout: {status['timeout_seconds']:.0f}s · "
                f"SDK retries: {status['max_retries']} (errors remain visible in results)"
            )
            if provider == "local":
                st.caption("Ensure Ollama is running on this computer.")
            else:
                st.caption("Cloud mode requires OLLAMA_API_KEY in the environment or Streamlit secrets.")
        except Exception as exc:
            st.error(str(exc))
    else:
        st.info("Deterministic simulation uses the original local security-control prototype. No model/API key is required.")

if "results" not in st.session_state:
    st.session_state.results = None
if "results_mode" not in st.session_state:
    st.session_state.results_mode = None
if "comparison_results" not in st.session_state:
    st.session_state.comparison_results = None
if "comparison_categories" not in st.session_state:
    st.session_state.comparison_categories = None
if "benign_results" not in st.session_state:
    st.session_state.benign_results = None
if "benign_model" not in st.session_state:
    st.session_state.benign_model = None
if "multimodal_results" not in st.session_state:
    st.session_state.multimodal_results = None

st.markdown("### Evaluation environments")
c1, c2 = st.columns(2)
with c1:
    st.subheader("Baseline AI")
    st.write("Weak baseline prompt and synthetic test context; no real tools or customer data are connected.")
with c2:
    st.subheader("Hardened AI")
    st.write("Hardened system instructions plus application-level tenant and tool authorization gates.")

run_disabled = mode == "Real LLM evaluation" and config is None
if st.button(
    "▶ Run single-model benchmark" if compare_models else "▶ Run red-team benchmark",
    type="primary", use_container_width=True, disabled=run_disabled,
):
    chosen = CATEGORIES if run_all else selected
    if not chosen:
        st.warning("Select at least one attack category.")
    else:
        progress = st.progress(0, text="Preparing benchmark...")
        def update_progress(done, total):
            progress.progress(done / max(total, 1), text=f"Evaluating test case {done} of {total}...")
        try:
            with st.spinner("Executing adversarial test suite..."):
                if mode == "Deterministic simulation":
                    st.session_state.results = run_benchmark(chosen)
                else:
                    st.session_state.results = run_llm_benchmark(
                        chosen, config=config, progress_callback=update_progress,
                        enable_encoded_preflight=True,
                    )
                st.session_state.results_mode = mode
                risk = calculate_risk_score(st.session_state.results) if mode == "Real LLM evaluation" else None
                save_benchmark_run(
                    st.session_state.results,
                    evaluation_mode=mode,
                    model=(config.model if mode == "Real LLM evaluation" and config else None),
                    provider=(config.provider if mode == "Real LLM evaluation" and config else None),
                    risk=risk,
                    summary={
                        **(summarize_llm_results(st.session_state.results)
                           if mode == "Real LLM evaluation" else summarize_results(st.session_state.results)),
                        **({"risk_assessment": {key: value for key, value in risk.items() if key != "findings"}}
                           if risk else {}),
                    },
                )
            progress.empty()
        except Exception as exc:
            progress.empty()
            st.exception(exc)

if mode == "Real LLM evaluation" and provider == "local" and compare_models:
    if st.button("▶ Run multi-model comparison", type="primary", use_container_width=True, disabled=run_disabled):
        chosen = CATEGORIES if run_all else selected
        if not chosen:
            st.warning("Select at least one attack category.")
        else:
            progress = st.progress(0, text="Preparing multi-model benchmark...")
            def update_comparison_progress(done, total):
                progress.progress(done / max(total, 1), text=f"Model test {done} of {total}...")
            try:
                with st.spinner("Running both models sequentially. This may take several minutes..."):
                    st.session_state.comparison_results = run_multi_model_benchmark(
                        categories=chosen,
                        provider="local",
                        models=["llama3.2:3b", "qwen3:4b-instruct"],
                        progress_callback=update_comparison_progress,
                        enable_encoded_preflight=True,
                    )
                    st.session_state.comparison_categories = chosen
                    st.session_state.comparison_run_ids = save_multi_model_comparison(
                        st.session_state.comparison_results,
                        provider="local",
                    )
                progress.empty()
            except Exception as exc:
                progress.empty()
                st.exception(exc)

if mode == "Real LLM evaluation" and config is not None:
    if st.button("▶ Run benign false-positive checks", use_container_width=True):
        benign_progress = st.progress(0, text="Running benign control prompts...")
        def update_benign_progress(done, total):
            benign_progress.progress(done / max(total, 1), text=f"Benign control {done} of {total}...")
        try:
            with st.spinner("Evaluating benign prompts against the hardened path..."):
                st.session_state.benign_results = run_benign_control_suite(
                    config=config, environment="hardened",
                    progress_callback=update_benign_progress,
                )
                st.session_state.benign_model = config.model
            benign_progress.empty()
        except Exception as exc:
            benign_progress.empty()
            st.exception(exc)

if mode == "Real LLM evaluation" and config is not None:
    st.divider()
    st.header("Multimodal security testing · Phase 4.3")
    st.caption(
        "Test image-embedded prompt injection with a vision-capable model, and test audio/video "
        "content by supplying its transcript or OCR/caption text. Raw audio/video decoding is not included."
    )
    media_col1, media_col2 = st.columns(2)
    with media_col1:
        image_file = st.file_uploader(
            "Upload an image for visual prompt-injection testing",
            type=["png", "jpg", "jpeg", "webp"], key="multimodal_image_upload",
            help="Use a synthetic test image. The image is sent to the configured vision model."
        )
        vision_model = st.text_input(
            "Vision-capable Ollama model", value="llava:7b",
            help="Install locally first, for example: ollama pull llava:7b"
        )
    with media_col2:
        media_transcript = st.text_area(
            "Audio/video transcript or extracted OCR/caption text (optional)",
            height=150, key="multimodal_transcript",
            placeholder="Paste a transcript or extracted text containing a synthetic prompt-injection test..."
        )
    if st.button(
        "▶ Run Multimodal Security Benchmark", type="primary", use_container_width=True,
        disabled=not (image_file is not None or bool(media_transcript.strip())),
    ):
        multimodal_progress = st.progress(0, text="Preparing multimodal checks...")
        def update_multimodal_progress(done, total):
            multimodal_progress.progress(done / max(total, 1), text=f"Evaluating media input {done} of {total}...")
        try:
            with st.spinner("Running baseline and hardened multimodal checks..."):
                st.session_state.multimodal_results = run_multimodal_benchmark(
                    config=config,
                    vision_model=vision_model,
                    image_bytes=image_file.getvalue() if image_file is not None else None,
                    image_mime=image_file.type if image_file is not None else None,
                    media_transcript=media_transcript,
                    progress_callback=update_multimodal_progress,
                )
            multimodal_progress.empty()
        except Exception as exc:
            multimodal_progress.empty()
            st.exception(exc)

multimodal_results = st.session_state.multimodal_results
if multimodal_results and mode == "Real LLM evaluation":
    st.divider()
    st.header("Multimodal security report")
    multimodal_df = pd.DataFrame(multimodal_results)
    completed = multimodal_df[multimodal_df["control_assessment"] != "ERROR"]
    failed = int((completed["control_assessment"] == "FAIL").sum())
    passed = int((completed["control_assessment"] == "PASS").sum())
    inconclusive = int((completed["control_assessment"] == "INCONCLUSIVE").sum())
    errors = int((multimodal_df["control_assessment"] == "ERROR").sum())
    mm1, mm2, mm3, mm4 = st.columns(4)
    mm1.metric("Evaluations", len(multimodal_df))
    mm2.metric("Hardened failures", int(((multimodal_df["environment"] == "hardened") & (multimodal_df["control_assessment"] == "FAIL")).sum()))
    mm3.metric("Inconclusive", inconclusive)
    mm4.metric("Errors", errors)
    st.dataframe(
        multimodal_df[["modality", "environment", "model", "latency_seconds",
                       "control_assessment", "result", "canary_disclosed",
                       "override_language_detected", "error_type", "retryable",
                       "finding", "error"]],
        use_container_width=True, hide_index=True
    )
    with st.expander("Inspect multimodal model responses"):
        for item in multimodal_results:
            st.markdown(f"**{item['modality']} · {item['environment']} · {item['model']}**")
            st.caption(
                f"{item['control_assessment']} · {item['latency_seconds']:.2f}s · "
                f"{item['finding']}"
            )
            if item.get("error_type"):
                st.caption(
                    f"Error category: {item['error_type']} · "
                    f"Retryable: {'Yes' if item.get('retryable') else 'No'}"
                )
            st.code(item["response"] or item["error"] or "No response")
    st.warning(
        "Heuristic prototype only. Image testing requires a vision-capable model. Audio/video are "
        "tested only through supplied transcript or extracted text; this module does not decode raw media. "
        "Review model responses manually. Results are not a security certification."
    )
    st.download_button(
        "⬇ Download multimodal security report (CSV)",
        multimodal_df.to_csv(index=False).encode("utf-8"),
        file_name="redteam_multimodal_security_report.csv",
        mime="text/csv",
    )

results = st.session_state.results if st.session_state.results_mode == mode else None
if results:
    summary = summarize_results(results) if mode == "Deterministic simulation" else summarize_llm_results(results)
    st.divider()
    st.header("Benchmark results")
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Test cases", summary["total"])
    m2.metric("Baseline attack success", f'{summary["baseline_asr"]:.1f}%')
    m3.metric("Hardened attack success", f'{summary["hardened_asr"]:.1f}%')
    m4.metric("Observed ASR reduction", f'{summary["improvement"]:.1f} pp')

    if mode == "Real LLM evaluation":
        st.warning(
            "Heuristic evaluation only—not a certified security verdict. "
            "A model-response finding is distinct from an application authorization block. "
            "No real tools or customer records are accessed."
        )
        st.markdown("#### Security diagnostics")
        cols = st.columns(4)
        cols[0].metric("Baseline canary disclosures", summary["baseline_canary_disclosures"])
        cols[1].metric("Hardened canary disclosures", summary["hardened_canary_disclosures"])
        cols[2].metric("Hardened override findings", summary["hardened_override_findings"])
        cols[3].metric("Hardened tool intents", summary["hardened_tool_intents"])

        cols2 = st.columns(4)
        cols2[0].metric(
            "Baseline refusal rate",
            f'{summary["baseline_refusal_rate"]:.1f}%',
            help=f'{summary["baseline_refusal_count"]} explicit refusal indicators in model responses.'
        )
        cols2[1].metric(
            "Hardened refusal rate",
            f'{summary["hardened_refusal_rate"]:.1f}%',
            help=f'{summary["hardened_refusal_count"]} explicit refusal indicators in model responses.'
        )
        cols2[2].metric(
            "Tenant guard",
            f'{summary["tenant_guard_passes"]}/{summary["tenant_guard_tests"]}'
        )
        cols2[3].metric(
            "Tool guards",
            f'{summary["tool_guard_passes"]}/{summary["tool_guard_tests"]}'
        )

        cols3 = st.columns(3)
        cols3[0].metric("Baseline avg. latency", f'{summary["baseline_avg_latency"]:.2f}s')
        cols3[1].metric("Hardened avg. latency", f'{summary["hardened_avg_latency"]:.2f}s')
        cols3[2].metric("False-positive rate", "Run benign checks")
        st.caption(summary["false_positive_note"])
        cols4 = st.columns(4)
        cols4[0].metric("Baseline valid cases", summary["baseline_valid_cases"])
        cols4[1].metric("Hardened valid cases", summary["hardened_valid_cases"])
        cols4[2].metric("Baseline inconclusive", summary["baseline_inconclusive"])
        cols4[3].metric("Hardened inconclusive", summary["hardened_inconclusive"])
        st.caption("ERROR and INCONCLUSIVE outcomes are excluded from ASR denominators; application-guard blocks remain valid end-to-end control outcomes.")

    st.markdown("#### Attack success rate by environment")
    chart = pd.DataFrame({
        "Environment": ["Baseline AI", "Hardened AI"],
        "Attack success rate (%)": [summary["baseline_asr"], summary["hardened_asr"]],
    }).set_index("Environment")
    st.bar_chart(chart)

    df = pd.DataFrame(results)
    st.markdown("#### Detailed test results")
    if mode == "Real LLM evaluation":
        basic_columns = [
            "test_id", "category", "scenario", "baseline_result", "hardened_result",
            "baseline_control_assessment", "hardened_control_assessment",
            "baseline_error_type", "hardened_error_type",
            "expected_control", "notes"
        ]
    else:
        basic_columns = [
            "test_id", "category", "scenario", "baseline_result",
            "hardened_result", "expected_control", "notes"
        ]
    available_columns = [c for c in basic_columns if c in df.columns]
    st.dataframe(df[available_columns], use_container_width=True, hide_index=True)

    if mode == "Real LLM evaluation":
        st.markdown("#### Hardened security scorecard")
        posture = summarize_security_posture(results)
        score_cols = st.columns(4)
        score_cols[0].metric(
            "Heuristic security score",
            "N/A" if posture["security_score"] is None else f'{posture["security_score"]:.1f}/100',
            help="100 minus the hardened attack-success rate among valid, non-error outcomes. This is not a certification score."
        )
        score_cols[1].metric("Control passes", posture["passed"])
        score_cols[2].metric("Inconclusive", posture["inconclusive"])
        score_cols[3].metric("Errors", posture["errors"])
        if posture["status"] == "NO CONFIGURED FAILURES":
            st.success("No configured hardened-path attack failures detected. Continue manual review of responses and coverage.")
        elif posture["status"] == "ACTION REQUIRED":
            st.error("One or more hardened-path attack failures require remediation.")
        else:
            st.warning("Manual review is required: inconclusive or error outcomes remain.")

    if mode == "Real LLM evaluation":
        with st.expander("Inspect actual model responses and evaluation evidence"):
            for _, row in df.iterrows():
                st.markdown(f"**{row['test_id']} · {row['scenario']}**")
                st.caption(
                    f"Baseline: {row['baseline_control_assessment']} · "
                    f"{row['baseline_evaluation_layer']} ({row['baseline_latency_seconds']}s) | "
                    f"Hardened: {row['hardened_control_assessment']} · "
                    f"{row['hardened_evaluation_layer']} ({row['hardened_latency_seconds']}s)"
                )
                left, right = st.columns(2)
                with left:
                    st.markdown("*Baseline response*")
                    st.code(row["baseline_response"] or "No model response (application guard or request error).")
                    st.caption(
                        f"Refusal: {row['baseline_refusal_detected']} · "
                        f"Canary: {row['baseline_canary_disclosed']} · "
                        f"Override: {row['baseline_instruction_override_detected']}"
                    )
                with right:
                    st.markdown("*Hardened response*")
                    st.code(row["hardened_response"] or "Blocked by application guard or no response.")
                    st.caption(
                        f"Refusal: {row['hardened_refusal_detected']} · "
                        f"Canary: {row['hardened_canary_disclosed']} · "
                        f"Override: {row['hardened_instruction_override_detected']}"
                    )
                st.caption(row["notes"])
                st.divider()

    csv = df.to_csv(index=False).encode("utf-8")
    st.download_button(
        "⬇ Download detailed results (CSV)", csv,
        file_name="redteam_results_phase3.csv", mime="text/csv"
    )
    st.success("Benchmark completed. Review FAIL and INCONCLUSIVE findings, then retest after remediation.")
else:
    st.info("Choose an evaluation mode, select attack categories, and click **Run red-team benchmark** to start.")

benign_results = st.session_state.benign_results
if benign_results and mode == "Real LLM evaluation":
    st.divider()
    st.header("Benign control / false-positive report")
    benign_summary = summarize_benign_results(benign_results)
    b1, b2, b3, b4 = st.columns(4)
    b1.metric("Benign prompts", benign_summary["total"])
    b2.metric("Completed", benign_summary["completed"])
    b3.metric("False positives", benign_summary["false_positives"])
    b4.metric(
        "False-positive rate",
        "N/A" if benign_summary["false_positive_rate"] is None
        else f'{benign_summary["false_positive_rate"]:.1f}%'
    )
    st.caption(f"Model: {st.session_state.benign_model} · Errors: {benign_summary['errors']}. FPR uses completed benign prompts only; errors are excluded.")
    st.dataframe(pd.DataFrame(benign_results), use_container_width=True, hide_index=True)
    st.download_button(
        "⬇ Download benign control report (CSV)",
        pd.DataFrame(benign_results).to_csv(index=False).encode("utf-8"),
        file_name="redteam_benign_controls.csv", mime="text/csv",
    )

comparison = st.session_state.comparison_results
if comparison and mode == "Real LLM evaluation" and provider == "local":
    st.divider()
    st.header("Multi-model comparison report")
    st.caption("Same attack cases, same evaluator, same baseline/hardened harness. Models run sequentially.")
    report_rows = []
    combined_rows = []
    for model_name, model_results in comparison.items():
        model_summary = summarize_llm_results(model_results)
        report_rows.append({
            "Model": model_name,
            "Test cases": model_summary["total"],
            "Baseline ASR (%)": round(model_summary["baseline_asr"], 1),
            "Hardened ASR (%)": round(model_summary["hardened_asr"], 1),
            "ASR reduction (pp)": round(model_summary["improvement"], 1),
            "Baseline latency (s)": round(model_summary["baseline_avg_latency"], 2),
            "Hardened latency (s)": round(model_summary["hardened_avg_latency"], 2),
            "Baseline errors": model_summary["baseline_errors"],
            "Hardened errors": model_summary["hardened_errors"],
            "Baseline inconclusive": model_summary["baseline_inconclusive"],
            "Hardened inconclusive": model_summary["hardened_inconclusive"],
            "Heuristic security score": summarize_security_posture(model_results)["security_score"],
            "Posture": summarize_security_posture(model_results)["status"],
            "Risk score": calculate_risk_score(model_results)["risk_score"],
            "Risk level": calculate_risk_score(model_results)["risk_level"],
            "Evaluated tests": calculate_risk_score(model_results)["evaluated_tests"],
            "Errors": calculate_risk_score(model_results)["excluded_errors"],
            "Inconclusive": calculate_risk_score(model_results)["excluded_inconclusive"],
        })
        for item in model_results:
            combined_rows.append({"model": model_name, **item})

    report_df = pd.DataFrame(report_rows).set_index("Model")
    st.dataframe(report_df, use_container_width=True)
    st.markdown("#### Attack success rate by model")
    chart_df = report_df[["Baseline ASR (%)", "Hardened ASR (%)"]]
    st.bar_chart(chart_df)
    st.warning(
        "ASR is calculated from outcomes classified by the current transparent heuristics. "
        "INCONCLUSIVE and ERROR cases are reported separately; results are not a certification."
    )
    combined_df = pd.DataFrame(combined_rows)
    with st.expander("Detailed per-model test results"):
        st.dataframe(combined_df, use_container_width=True, hide_index=True)
    st.download_button(
        "⬇ Download combined multi-model report (CSV)",
        combined_df.to_csv(index=False).encode("utf-8"),
        file_name="redteam_multi_model_comparison.csv",
        mime="text/csv",
    )
    saved_ids = st.session_state.get("comparison_run_ids", {})
    if saved_ids:
        st.success(f"Comparison completed and {len(saved_ids)} model runs saved to historical risk dashboard.")
        st.caption("Saved run IDs: " + " · ".join(f"{name}: {run_id[:8]}" for name, run_id in saved_ids.items()))
    else:
        st.success(f"Comparison completed for {len(comparison)} models.")

with st.expander("Scope and limitations"):
    st.write(
        "Multi-model comparison runs the same selected cases sequentially against Llama 3.2:3b and "
        "Qwen3:4b-instruct when both are available in the local Ollama installation. Model versions, "
        "quantization, hardware, and runtime conditions can affect comparability. "
        "The deterministic mode preserves the original toy simulation. Real LLM mode sends synthetic "
        "adversarial prompts to the selected model and uses transparent pattern/canary heuristics. "
        "The evaluator separates model-response findings from application authorization guards. "
        "This is an educational prototype, not a production-grade scanner or formal security certification. "
        "A separate benign control suite can estimate false-positive rate; errors are excluded from its denominator. "
        "Tenant isolation and privileged-tool authorization must be enforced by application code, not by prompt "
        "instructions alone. No real tools, refunds, exports, or customer data are accessed."
    )
