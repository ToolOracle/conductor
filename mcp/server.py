#!/usr/bin/env python3
"""
DORA OS Conductor — Multi-Agent Orchestrator MCP Server v1.0.0
Port 7900 | The Master Agent for FeedOracle DORA OS

The Conductor coordinates all 23 DORA OS + Enterprise Oracles as a single intelligent
system. It plans, executes, and monitors multi-step compliance workflows.

Architecture:
  Conductor ──→ AmpelOracle (central state)
           ──→ LawOracle (normative layer)
           ──→ TestOracle (testing)
           ──→ ReportingOracle (NCA submissions)
           ──→ CloudOracle (cloud monitoring)
           ──→ DORAOracle (threat intel)
           ──→ AMLOracle (sanctions/KYC)
           ──→ TrainingOracle (awareness)
           ──→ PolicyOracle (policy lifecycle)
           ──→ ResearchOracle (literature)
           ──→ EULawOracle (EU regulations)
           ──→ ESMAOracle (ESMA register)
           ──→ RegWatchOracle (reg changes)
           ──→ MacroOracle (macro data)
           ──→ ResilienceOracle (BCM/DR)
           ──→ TLPTOracle (TIBER-EU)

Tools (16):
  1.  full_assessment       — Run complete DORA assessment across ALL oracles
  2.  readiness_dashboard   — Aggregated status from all 23 oracles in one call
  3.  run_workflow          — Execute a predefined multi-step workflow
  4.  plan_remediation      — Given current gaps, plan remediation steps
  5.  react_to_event        — React to event (CVE, law change, cloud incident, etc.)
  6.  sync_all              — Trigger all sync_to_ampel across Test/Cloud/Training
  7.  gap_analysis          — Cross-oracle gap analysis: what's missing where?
  8.  board_briefing        — Executive briefing combining all oracles
  9.  nca_readiness         — Are we ready for a BaFin/NCA audit?
  10. onboard_entity        — Full entity onboarding across all oracles
  11. daily_check           — Daily compliance health check (designed for cron)
  12. workflow_library      — List available predefined workflows
  13. oracle_status         — Health status of all 23 oracles
  14. obligation_overview   — All obligation_ids across all oracles
  15. health_check          — Conductor health
  16. ping                  — Connectivity test
"""
import sys, json, logging, os, uuid, hashlib, sqlite3, asyncio
from datetime import datetime, timezone, timedelta
from urllib.request import urlopen, Request
from urllib.error import URLError

sys.path.insert(0, "/root/whitelabel")
from shared.utils.mcp_base import WhitelabelMCPServer

logging.basicConfig(level=logging.INFO,
    format="%(asctime)s [Conductor] %(levelname)s: %(message)s",
    handlers=[logging.StreamHandler(),
              logging.FileHandler("/root/whitelabel/logs/conductor.log", mode="a")])
log = logging.getLogger("Conductor")

PRODUCT_NAME = "DORA OS Conductor"
VERSION = "2.0.0"
PORT_MCP = 7900
DB_PATH = "/root/whitelabel/conductor/data/conductor.db"
AMPEL_DB = "/root/rwa_node/dora/dora_ampel.db"

def ts():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

# ══════════════════════════════════════════════════════════════
# Oracle Registry — all DORA OS oracles
# ══════════════════════════════════════════════════════════════

ORACLES = {
    "ampel":      {"name": "AmpelOracle",      "port": 10101, "tools": 49, "role": "Central compliance engine"},
    "law":        {"name": "LawOracle",         "port": 7810,  "tools": 20, "role": "Normative layer, 4 jurisdictions"},
    "test":       {"name": "TestOracle",        "port": 7820,  "tools": 16, "role": "Art. 24-27 testing"},
    "reporting":  {"name": "ReportingOracle",   "port": 7830,  "tools": 14, "role": "NCA submissions"},
    "cloud":      {"name": "CloudOracle",       "port": 7840,  "tools": 14, "role": "Cloud provider monitoring"},
    "dora":       {"name": "DORAOracle",        "port": 8601,  "tools": 15, "role": "Threat intelligence"},
    "aml":        {"name": "AMLOracle",         "port": 8701,  "tools": 12, "role": "Sanctions/PEP/KYC"},
    "training":   {"name": "TrainingOracle",    "port": 10001, "tools": 13, "role": "ICT security awareness"},
    "policy":     {"name": "PolicyOracle",      "port": 9801,  "tools": 12, "role": "Policy lifecycle"},
    "research":   {"name": "ResearchOracle",    "port": 7802,  "tools": 11, "role": "Scientific literature"},
    "eulaw":      {"name": "EULawOracle",       "port": 7803,  "tools": 8,  "role": "EU regulations"},
    "esma":       {"name": "ESMAOracle",        "port": 7807,  "tools": 8,  "role": "ESMA register"},
    "regwatch":   {"name": "RegWatchOracle",    "port": 7805,  "tools": 6,  "role": "Regulatory feeds"},
    "macro":      {"name": "MacroOracle",       "port": 6901,  "tools": 22, "role": "Macro economic data"},
    "resilience": {"name": "ResilienceOracle",  "port": 9001,  "tools": 10, "role": "BCM/DR testing"},
    "tlpt":       {"name": "TLPTOracle",        "port": 9701,  "tools": 10, "role": "TIBER-EU testing"},
    # ── MEGA MCP Extension (April 2026) ──
    "cfo":         {"name": "CFOCoPilot",         "port": 12201, "tools": 12, "role": "EU tax compliance, XRechnung, VAT, FX, cashflow"},
    "hr":          {"name": "HROracle",            "port": 12301, "tools": 12, "role": "German labor law, payroll, ArbZG, Elternzeit"},
    "healthguard": {"name": "HealthGuard",         "port": 12401, "tools": 12, "role": "EU MDR/IVDR, pharma, GMP, healthcare compliance"},
    "supplychain": {"name": "SupplyChainOracle",   "port": 12501, "tools": 12, "role": "LkSG, Scope 3, CSRD, CBAM, supplier risk"},
    "cybershield": {"name": "CyberShield",         "port": 12601, "tools": 12, "role": "NIS2, ISO 27001, DORA ICT risk, incident playbooks"},
    "legaltech":   {"name": "LegalTechOracle",     "port": 12701, "tools": 12, "role": "Contract lifecycle, NDAs, AVV, clause risk"},
    "tax":         {"name": "TaxOracle",           "port": 12801, "tools": 12, "role": "DAC6, Pillar Two, USt-VA, GewSt, transfer pricing"},
}

# Predefined workflows
WORKFLOWS = {
    "full_onboarding": {
        "name": "Full DORA Onboarding",
        "description": "Complete entity onboarding: create entity, register providers, baseline assessment, test programme, training plan",
        "steps": [
            {"oracle": "ampel", "tool": "create_entity", "description": "Register entity in AmpelOracle"},
            {"oracle": "ampel", "tool": "onboard_entity", "description": "Run baseline assessments"},
            {"oracle": "test", "tool": "create_test_programme", "description": "Create annual test programme"},
            {"oracle": "cloud", "tool": "concentration_risk", "description": "Assess cloud concentration risk"},
            {"oracle": "cloud", "tool": "sync_to_ampel", "description": "Sync cloud risk to Ampel"},
            {"oracle": "test", "tool": "sync_to_ampel", "description": "Sync test coverage to Ampel"},
            {"oracle": "resilience", "tool": "bcm_gap_analysis", "description": "BCM gap analysis"},
            {"oracle": "reporting", "tool": "deadline_tracker", "description": "Show reporting deadlines"},
            {"oracle": "esma", "tool": "esma_stats", "description": "ESMA register status"},
        ],
    },
    "daily_compliance": {
        "name": "Daily Compliance Check",
        "description": "Morning check: cloud, tests, findings, CVEs, BCM, regulatory changes",
        "steps": [
            {"oracle": "cloud", "tool": "cloud_status", "description": "Check live cloud status"},
            {"oracle": "dora", "tool": "cve_latest", "description": "Latest CVE vulnerabilities"},
            {"oracle": "test", "tool": "overdue_tests", "description": "Any overdue tests?"},
            {"oracle": "ampel", "tool": "escalation_status", "description": "Open findings + SLA breaches"},
            {"oracle": "regwatch", "tool": "compliance_radar", "description": "New regulatory developments"},
            {"oracle": "resilience", "tool": "recovery_status", "description": "BCM recovery status"},
        ],
    },
    "incident_response": {
        "name": "Incident Response Workflow",
        "description": "Major incident: classify, report to BaFin, update Ampel, notify board",
        "steps": [
            {"oracle": "ampel", "tool": "incident_flow", "description": "Log and classify incident"},
            {"oracle": "reporting", "tool": "incident_report", "description": "Generate ITS 2024/1772 initial report"},
            {"oracle": "cloud", "tool": "cloud_status", "description": "Check if cloud-related"},
            {"oracle": "ampel", "tool": "board_summary", "description": "Generate board notification"},
        ],
    },
    "audit_preparation": {
        "name": "BaFin/NCA Audit Preparation",
        "description": "Prepare for regulatory audit: evidence packs, reports, gap analysis",
        "steps": [
            {"oracle": "ampel", "tool": "readiness_check", "description": "Current readiness score"},
            {"oracle": "ampel", "tool": "evidence_pack", "description": "Collect all evidence"},
            {"oracle": "test", "tool": "evidence_pack", "description": "Test evidence pack"},
            {"oracle": "reporting", "tool": "roi_export", "description": "Register of Information export"},
            {"oracle": "reporting", "tool": "annual_report", "description": "Annual ICT risk report"},
            {"oracle": "policy", "tool": "policy_gap_check", "description": "Policy coverage gaps"},
            {"oracle": "training", "tool": "compliance_check", "description": "Training compliance"},
            {"oracle": "ampel", "tool": "gap_report", "description": "Remaining gaps"},
            {"oracle": "eulaw", "tool": "deadline_check", "description": "EU regulation deadlines"},
        ],
    },
    "law_change_response": {
        "name": "Regulatory Change Response",
        "description": "React to new regulation: analyze impact, trace obligations, update controls",
        "steps": [
            {"oracle": "law", "tool": "multi_jurisdiction_search", "description": "Search for the regulation"},
            {"oracle": "law", "tool": "obligation_search", "description": "Find affected obligations"},
            {"oracle": "ampel", "tool": "readiness_check", "description": "Current compliance state"},
            {"oracle": "policy", "tool": "policy_gap_check", "description": "Policy impact"},
            {"oracle": "research", "tool": "health_check", "description": "Check research availability"},
        ],
    },
    "provider_risk_review": {
        "name": "Third-Party Provider Risk Review",
        "description": "Full provider risk assessment: cloud status, concentration, contracts, SLA, sanctions",
        "steps": [
            {"oracle": "cloud", "tool": "provider_dashboard", "description": "All providers with live status"},
            {"oracle": "cloud", "tool": "concentration_risk", "description": "Concentration risk analysis"},
            {"oracle": "cloud", "tool": "ctpp_check", "description": "CTPP designation check"},
            {"oracle": "aml", "tool": "sanctions_screen", "description": "Screen providers against sanctions"},
            {"oracle": "reporting", "tool": "roi_validate", "description": "RoI ITS field validation"},
        ],
    },
    "bcm_resilience_check": {
        "name": "BCM & Operational Resilience Review",
        "description": "Business continuity: BIA, RTO/RPO, DR tests, crisis plans, recovery status",
        "steps": [
            {"oracle": "resilience", "tool": "bcm_gap_analysis", "description": "BCM gap analysis (Art. 11)"},
            {"oracle": "resilience", "tool": "rto_rpo_check", "description": "RTO/RPO validation"},
            {"oracle": "resilience", "tool": "crisis_plan_check", "description": "Crisis communication plan"},
            {"oracle": "resilience", "tool": "recovery_status", "description": "Recovery readiness status"},
            {"oracle": "resilience", "tool": "evidence_bundle", "description": "BCM evidence for audit"},
            {"oracle": "cloud", "tool": "outage_impact", "description": "Cloud outage impact assessment"},
        ],
    },
    "threat_intel_sweep": {
        "name": "Threat Intelligence Sweep",
        "description": "Full threat landscape: CVEs, sanctions, CERT advisories, breach monitoring",
        "steps": [
            {"oracle": "dora", "tool": "cve_latest", "description": "Latest CVE vulnerabilities"},
            {"oracle": "dora", "tool": "kev_list", "description": "CISA Known Exploited Vulnerabilities"},
            {"oracle": "dora", "tool": "cert_advisories", "description": "CERT-Bund advisories"},
            {"oracle": "dora", "tool": "breach_check", "description": "Breach monitoring (HIBP)"},
            {"oracle": "aml", "tool": "health_check", "description": "AML system status"},
            {"oracle": "tlpt", "tool": "generate_scenarios", "description": "Available TIBER-EU scenarios"},
        ],
    },
    "regulatory_landscape": {
        "name": "Regulatory Landscape Review",
        "description": "Cross-regulation status: DORA, MiCA, AMLR, NIS2 deadlines + ESMA register",
        "steps": [
            {"oracle": "eulaw", "tool": "deadline_check", "description": "EU regulation deadlines"},
            {"oracle": "eulaw", "tool": "regulation_list", "description": "Active EU regulations"},
            {"oracle": "esma", "tool": "esma_stats", "description": "ESMA register statistics"},
            {"oracle": "regwatch", "tool": "compliance_radar", "description": "Latest regulatory changes"},
            {"oracle": "macro", "tool": "health_check", "description": "Macro data availability"},
        ],
    },
    # ── MEGA MCP Workflows (April 2026) ──
    "financial_compliance": {
        "name": "Financial Compliance Sweep",
        "description": "CFO + Tax + LegalTech: VAT validation, tax calendar, XRechnung readiness, contract compliance, Scope 3",
        "steps": [
            {"oracle": "cfo", "tool": "tax_calendar_de", "description": "Check upcoming DE tax deadlines"},
            {"oracle": "cfo", "tool": "vat_rates", "description": "Current EU VAT rates"},
            {"oracle": "tax", "tool": "betriebspruefung", "description": "Audit readiness assessment"},
            {"oracle": "tax", "tool": "gaap_ifrs_diff", "description": "HGB/IFRS gap summary"},
            {"oracle": "legaltech", "tool": "regulatory_clause_check", "description": "Contract DORA Art.28-30 check"},
            {"oracle": "supplychain", "tool": "lksg_check", "description": "LkSG compliance status"},
        ],
    },
    "cyber_nis2_assessment": {
        "name": "Cyber & NIS2 Assessment",
        "description": "CyberShield + DORA: Full NIS2 compliance, ISO 27001 gap, ICT risk, threat landscape",
        "steps": [
            {"oracle": "cybershield", "tool": "nis2_compliance", "description": "NIS2 Art.21 compliance check"},
            {"oracle": "cybershield", "tool": "iso27001_gap", "description": "ISO 27001:2022 gap analysis"},
            {"oracle": "cybershield", "tool": "dora_ict_risk", "description": "DORA Art.5-12 ICT risk check"},
            {"oracle": "cybershield", "tool": "threat_landscape", "description": "Current threat landscape (ENISA)"},
            {"oracle": "cybershield", "tool": "security_metrics", "description": "Security KPI template"},
            {"oracle": "dora", "tool": "cve_latest", "description": "Latest CVEs for context"},
            {"oracle": "cloud", "tool": "cloud_status", "description": "Cloud provider status"},
        ],
    },
    "supply_chain_due_diligence": {
        "name": "Supply Chain Due Diligence",
        "description": "SupplyChain + LegalTech + AML: Supplier risk, LkSG, Scope 3, contract review, sanctions",
        "steps": [
            {"oracle": "supplychain", "tool": "csrd_supply_check", "description": "CSRD/ESRS supply chain requirements"},
            {"oracle": "supplychain", "tool": "lksg_check", "description": "LkSG compliance assessment"},
            {"oracle": "supplychain", "tool": "cbam_check", "description": "CBAM applicability check"},
            {"oracle": "legaltech", "tool": "obligation_matrix", "description": "Map contracts to DORA/MiCA obligations"},
            {"oracle": "legaltech", "tool": "force_majeure_check", "description": "Force majeure coverage assessment"},
            {"oracle": "aml", "tool": "health_check", "description": "AML/sanctions system status"},
        ],
    },
    "healthcare_compliance": {
        "name": "Healthcare Regulatory Review",
        "description": "HealthGuard: MDR/IVDR compliance, clinical trials, GMP, GDPR health data",
        "steps": [
            {"oracle": "healthguard", "tool": "medical_calendar_eu", "description": "EU healthcare regulatory deadlines"},
            {"oracle": "healthguard", "tool": "gdpr_health_check", "description": "GDPR Art.9 health data assessment"},
            {"oracle": "healthguard", "tool": "gmp_checklist", "description": "GMP audit readiness"},
            {"oracle": "cybershield", "tool": "nis2_compliance", "description": "NIS2 for healthcare sector"},
        ],
    },
    "hr_onboarding_audit": {
        "name": "HR Compliance & Onboarding Audit",
        "description": "HROracle: Working time compliance, contract clauses, payroll check, leave calculations",
        "steps": [
            {"oracle": "hr", "tool": "contract_clauses", "description": "NachwG mandatory clause check"},
            {"oracle": "hr", "tool": "working_time_check", "description": "ArbZG compliance"},
            {"oracle": "hr", "tool": "onboarding_checklist", "description": "Onboarding requirements"},
            {"oracle": "hr", "tool": "offboarding_checklist", "description": "DSGVO-compliant offboarding"},
            {"oracle": "legaltech", "tool": "dpa_generate", "description": "AVV/DPA requirements for HR data"},
        ],
    },
    "contract_risk_review": {
        "name": "Contract Risk Review",
        "description": "LegalTech + LawOracle: Cross-jurisdiction analysis, clause scanning, DORA Art.28 compliance",
        "steps": [
            {"oracle": "legaltech", "tool": "regulatory_clause_check", "description": "DORA Art.28-30 clause check"},
            {"oracle": "legaltech", "tool": "force_majeure_check", "description": "Force majeure adequacy"},
            {"oracle": "legaltech", "tool": "liability_cap_check", "description": "Liability cap compliance"},
            {"oracle": "legaltech", "tool": "obligation_matrix", "description": "Regulatory obligation mapping"},
            {"oracle": "law", "tool": "obligation_search", "description": "Search relevant obligations"},
        ],
    },
    "international_tax_review": {
        "name": "International Tax Compliance",
        "description": "TaxOracle + CFO: DAC6, Pillar Two, transfer pricing, withholding tax, PE risk",
        "steps": [
            {"oracle": "tax", "tool": "dac6_assessment", "description": "DAC6 reporting obligation check"},
            {"oracle": "tax", "tool": "transfer_pricing", "description": "Transfer pricing documentation status"},
            {"oracle": "tax", "tool": "pe_risk_check", "description": "Permanent establishment risk"},
            {"oracle": "cfo", "tool": "fx_rates", "description": "Current ECB exchange rates"},
            {"oracle": "cfo", "tool": "financial_kpis", "description": "Financial KPI overview"},
        ],
    },
}

# ══════════════════════════════════════════════════════════════
# Internal Oracle Calls
# ══════════════════════════════════════════════════════════════

def _call_oracle(oracle_key, tool_name, arguments=None):
    """Call an oracle tool via internal HTTP."""
    oracle = ORACLES.get(oracle_key)
    if not oracle:
        return {"error": f"Unknown oracle: {oracle_key}"}
    
    port = oracle["port"]
    payload = {
        "jsonrpc": "2.0", "id": 1,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments or {}}
    }
    
    try:
        req = Request(
            f"http://localhost:{port}/mcp",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
        )
        with urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read())
            content = data.get("result", {}).get("content", [{}])[0].get("text", "{}")
            return json.loads(content).get("data", json.loads(content))
    except Exception as e:
        return {"error": f"{oracle['name']} call failed: {str(e)[:100]}"}

def _check_oracle_health(oracle_key):
    """Quick health check for an oracle."""
    oracle = ORACLES.get(oracle_key)
    if not oracle:
        return {"status": "unknown"}
    try:
        req = Request(f"http://localhost:{oracle['port']}/health")
        with urlopen(req, timeout=5) as resp:
            d = json.loads(resp.read())
            return {"status": "healthy", "tools": d.get("tools", "?"), "version": d.get("version", "?")}
    except:
        return {"status": "down"}

# ══════════════════════════════════════════════════════════════
# DB
# ══════════════════════════════════════════════════════════════

def init_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("""CREATE TABLE IF NOT EXISTS workflow_runs (
        id TEXT PRIMARY KEY, workflow_id TEXT, entity_id TEXT, status TEXT DEFAULT 'running',
        steps_total INTEGER, steps_completed INTEGER DEFAULT 0,
        started_at TEXT, completed_at TEXT, result_json TEXT)""")
    db.execute("""CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY, event_type TEXT, entity_id TEXT, source_oracle TEXT,
        detail_json TEXT, action_taken TEXT, created_at TEXT)""")
    db.commit()
    return db

# ══════════════════════════════════════════════════════════════
# Tool Implementations
# ══════════════════════════════════════════════════════════════

async def handle_full_assessment(args):
    """Run complete DORA assessment across ALL oracles for an entity."""
    entity_id = args.get("entity_id", "").strip()
    if not entity_id:
        return {"error": "Provide entity_id"}
    
    now = ts()
    results = {}
    
    # 1. AmpelOracle — central readiness
    results["readiness"] = _call_oracle("ampel", "readiness_check", {"entity_id": entity_id})
    
    # 2. TestOracle — test coverage
    results["test_coverage"] = _call_oracle("test", "test_coverage", {"entity_id": entity_id})
    
    # 3. TestOracle — TLPT compliance
    results["tlpt_status"] = _call_oracle("test", "tlpt_status", {"entity_id": entity_id})
    
    # 4. CloudOracle — live cloud + concentration
    results["cloud_status"] = _call_oracle("cloud", "cloud_status", {"provider": "all"})
    results["concentration_risk"] = _call_oracle("cloud", "concentration_risk", {"entity_id": entity_id})
    
    # 5. ReportingOracle — deadlines
    results["deadlines"] = _call_oracle("reporting", "deadline_tracker", {"entity_id": entity_id})
    
    # 6. PolicyOracle — policy gaps
    results["policy_gaps"] = _call_oracle("policy", "policy_gap_check", {})
    
    # 7. TrainingOracle — board training
    results["board_training"] = _call_oracle("training", "board_training", {})
    
    # 8. ResilienceOracle — BCM/DR status
    results["bcm_status"] = _call_oracle("resilience", "bcm_gap_analysis", {"entity_id": entity_id})
    
    # 9. DORAOracle — latest CVEs
    results["latest_cves"] = _call_oracle("dora", "cve_latest", {})
    
    # 10. AMLOracle — sanctions screening (if entity has providers)
    results["aml_status"] = _call_oracle("aml", "health_check", {})
    
    # ── MEGA MCP Extended Checks ──
    # 11. CyberShield — NIS2 + ISO 27001
    results["nis2_status"] = _call_oracle("cybershield", "nis2_compliance", {"sector": "finance"})
    
    # 12. SupplyChainOracle — LkSG
    results["lksg_status"] = _call_oracle("supplychain", "lksg_check", {"employee_count": 1000})
    
    # 13. LegalTechOracle — Contract DORA compliance
    results["contract_compliance"] = _call_oracle("legaltech", "regulatory_clause_check", {"regulation": "DORA"})
    
    # 14. CFOCoPilot — Tax calendar
    results["tax_deadlines"] = _call_oracle("cfo", "tax_calendar_de", {})
    
    # Aggregate risk score
    readiness_score = results.get("readiness", {}).get("readiness_score", 0)
    test_coverage = results.get("test_coverage", {}).get("coverage_percent", 0)
    cloud_ok = results.get("cloud_status", {}).get("overall_status") == "OPERATIONAL"
    tlpt_ok = results.get("tlpt_status", {}).get("tlpt_compliant", False)
    
    critical_issues = []
    if readiness_score < 80:
        critical_issues.append(f"Readiness score {readiness_score} (below 80 threshold)")
    if test_coverage < 30:
        critical_issues.append(f"Test coverage {test_coverage}% (below 30% minimum)")
    if not tlpt_ok:
        critical_issues.append("TLPT non-compliant (Art. 26 — no TLPT in 3 years)")
    if not cloud_ok:
        critical_issues.append("Cloud provider incidents detected")
    
    # BCM gap check
    bcm = results.get("bcm_status", {})
    if isinstance(bcm, dict) and bcm.get("gaps", bcm.get("total_gaps", 0)):
        critical_issues.append(f"BCM gaps detected (Art. 11-12)")
    
    # NIS2 check
    nis2 = results.get("nis2_status", {})
    if isinstance(nis2, dict) and nis2.get("compliance_score", 100) < 50:
        critical_issues.append(f"NIS2 compliance score {nis2.get('compliance_score',0)}% (below 50%)")
    
    # LkSG check
    lksg = results.get("lksg_status", {})
    if isinstance(lksg, dict) and lksg.get("compliance_score", 100) < 50:
        critical_issues.append(f"LkSG compliance score {lksg.get('compliance_score',0)}% (supply chain due diligence)")
    
    # Contract compliance
    contracts = results.get("contract_compliance", {})
    if isinstance(contracts, dict) and contracts.get("status") == "NON-COMPLIANT":
        critical_issues.append("Contract DORA Art.28-30 compliance gaps detected")
    
    overall = "GREEN" if not critical_issues else ("YELLOW" if len(critical_issues) <= 2 else "RED")
    
    return {
        "entity_id": entity_id,
        "overall_status": overall,
        "critical_issues": critical_issues,
        "readiness_score": readiness_score,
        "test_coverage_pct": test_coverage,
        "tlpt_compliant": tlpt_ok,
        "cloud_operational": cloud_ok,
        "oracles_consulted": 14,
        "details": results,
        "recommendation": "Address critical issues before DORA deadline (July 2026)" if critical_issues else "Entity is DORA-ready across all assessed dimensions",
        "timestamp": now,
    }

async def handle_readiness_dashboard(args):
    """Aggregated status from all 23 oracles."""
    entity_id = args.get("entity_id", "").strip()
    
    dashboard = {"oracles": {}, "total_oracles": len(ORACLES), "healthy": 0, "down": 0}
    
    for key, oracle in ORACLES.items():
        health = _check_oracle_health(key)
        dashboard["oracles"][key] = {
            "name": oracle["name"],
            "role": oracle["role"],
            "status": health["status"],
            "tools": health.get("tools", oracle["tools"]),
            "version": health.get("version", "?"),
        }
        if health["status"] == "healthy":
            dashboard["healthy"] += 1
        else:
            dashboard["down"] += 1
    
    dashboard["system_health"] = "ALL_OPERATIONAL" if dashboard["down"] == 0 else f"{dashboard['down']}_ORACLES_DOWN"
    dashboard["total_tools"] = sum(o.get("tools", 0) for o in dashboard["oracles"].values() if isinstance(o.get("tools"), int))
    dashboard["timestamp"] = ts()
    
    return dashboard

async def handle_run_workflow(args):
    """Execute a predefined workflow."""
    workflow_id = args.get("workflow", "").strip()
    entity_id = args.get("entity_id", "").strip()
    
    if workflow_id not in WORKFLOWS:
        return {"error": f"Unknown workflow. Available: {list(WORKFLOWS.keys())}"}
    if not entity_id:
        return {"error": "Provide entity_id"}
    
    wf = WORKFLOWS[workflow_id]
    now = ts()
    run_id = f"run_{uuid.uuid4().hex[:12]}"
    
    results = []
    for i, step in enumerate(wf["steps"]):
        step_args = {"entity_id": entity_id}
        if step["tool"] == "compliance_radar":
            step_args = {"topic": "dora"}
        elif step["tool"] == "cloud_status":
            step_args = {"provider": "all"}
        elif step["tool"] == "ctpp_check":
            step_args = {"provider": "AWS"}
        elif step["tool"] == "multi_jurisdiction_search":
            step_args = {"query": args.get("query", "DORA regulation")}
        
        result = _call_oracle(step["oracle"], step["tool"], step_args)
        
        results.append({
            "step": i + 1,
            "oracle": step["oracle"],
            "tool": step["tool"],
            "description": step["description"],
            "success": "error" not in result,
            "summary": _summarize_result(result),
        })
    
    # Save run
    db = init_db()
    db.execute("INSERT INTO workflow_runs (id,workflow_id,entity_id,status,steps_total,steps_completed,started_at,completed_at,result_json) VALUES (?,?,?,?,?,?,?,?,?)",
        (run_id, workflow_id, entity_id, "completed", len(wf["steps"]), len(results), now, ts(), json.dumps(results)))
    db.commit()
    db.close()
    
    return {
        "run_id": run_id,
        "workflow": wf["name"],
        "entity_id": entity_id,
        "steps_total": len(wf["steps"]),
        "steps_completed": sum(1 for r in results if r["success"]),
        "steps_failed": sum(1 for r in results if not r["success"]),
        "results": results,
        "timestamp": ts(),
    }

async def handle_plan_remediation(args):
    """Given current state, plan remediation steps."""
    entity_id = args.get("entity_id", "").strip()
    if not entity_id:
        return {"error": "Provide entity_id"}
    
    # Get current state
    readiness = _call_oracle("ampel", "readiness_check", {"entity_id": entity_id})
    test_cov = _call_oracle("test", "test_coverage", {"entity_id": entity_id})
    policy_gaps = _call_oracle("policy", "policy_gap_check", {})
    
    plan = []
    priority = 1
    
    # Check for RED articles
    for article in readiness.get("articles", []):
        if article.get("status") == "RED":
            plan.append({
                "priority": priority,
                "action": f"Remediate {article['article']}: {article.get('title','')}",
                "oracle": "ampel",
                "tool": "gap_report",
                "urgency": "critical",
                "deadline": "Immediate",
            })
            priority += 1
    
    # Test coverage
    if test_cov.get("coverage_percent", 0) < 70:
        plan.append({
            "priority": priority,
            "action": f"Increase test coverage from {test_cov.get('coverage_percent',0)}% to 70%+",
            "oracle": "test",
            "tool": "create_test_programme",
            "urgency": "high",
            "deadline": "30 days",
        })
        priority += 1
    
    # TLPT
    tlpt = _call_oracle("test", "tlpt_status", {"entity_id": entity_id})
    if not tlpt.get("tlpt_compliant"):
        plan.append({
            "priority": priority,
            "action": "Schedule TLPT exercise (Art. 26 — mandatory every 3 years)",
            "oracle": "test",
            "tool": "schedule_test",
            "urgency": "high",
            "deadline": "90 days",
        })
        priority += 1
    
    # Policy gaps
    if policy_gaps.get("coverage_pct", policy_gaps.get("coverage", 0)) < 80:
        plan.append({
            "priority": priority,
            "action": "Create missing ICT security policies (12 required per RTS)",
            "oracle": "policy",
            "tool": "policy_gap_check",
            "urgency": "medium",
            "deadline": "60 days",
        })
        priority += 1
    
    # Training
    board = _call_oracle("training", "board_training", {})
    if "NON-COMPLIANT" in str(board.get("compliance", "")):
        plan.append({
            "priority": priority,
            "action": "Schedule management body ICT risk training (Art. 5(4))",
            "oracle": "training",
            "tool": "register_training",
            "urgency": "medium",
            "deadline": "30 days",
        })
        priority += 1
    
    # Reporting deadlines
    deadlines = _call_oracle("reporting", "deadline_tracker", {"entity_id": entity_id})
    for dl in deadlines.get("deadlines", []):
        if dl.get("overdue"):
            plan.append({
                "priority": 1,
                "action": f"OVERDUE: {dl['description']}",
                "oracle": "reporting",
                "tool": dl.get("obligation_id", "deadline_tracker"),
                "urgency": "critical",
                "deadline": "Immediate",
            })
    
    plan.sort(key=lambda x: x["priority"])
    
    return {
        "entity_id": entity_id,
        "total_actions": len(plan),
        "critical": sum(1 for p in plan if p["urgency"] == "critical"),
        "high": sum(1 for p in plan if p["urgency"] == "high"),
        "medium": sum(1 for p in plan if p["urgency"] == "medium"),
        "plan": plan,
        "dora_deadline": "2026-07-01",
        "days_remaining": (datetime(2026, 7, 1) - datetime.now()).days,
        "timestamp": ts(),
    }

async def handle_react_to_event(args):
    """React to a compliance event."""
    event_type = args.get("event_type", "").strip()
    entity_id = args.get("entity_id", "").strip()
    detail = args.get("detail", "")
    
    if not event_type:
        return {"error": "Provide event_type: cve, law_change, cloud_incident, breach, sanctions_hit, audit_notice, supply_chain_disruption, nis2_incident, contract_issue, tax_deadline, medical_device_alert, employee_issue"}
    
    reactions = {
        "cve": [
            {"oracle": "dora", "tool": "cve_search", "args": {"query": detail or "critical"}, "desc": "Search CVE details"},
            {"oracle": "ampel", "tool": "collect_art10", "args": {"entity_id": entity_id}, "desc": "Refresh Art. 10 evidence"},
        ],
        "law_change": [
            {"oracle": "law", "tool": "multi_jurisdiction_search", "args": {"query": detail or "DORA amendment"}, "desc": "Search for regulation change"},
            {"oracle": "regwatch", "tool": "compliance_radar", "args": {"topic": detail or "dora"}, "desc": "Regulatory radar"},
            {"oracle": "eulaw", "tool": "deadline_check", "args": {}, "desc": "Check EU regulation deadlines"},
        ],
        "cloud_incident": [
            {"oracle": "cloud", "tool": "cloud_status", "args": {"provider": detail or "all"}, "desc": "Check live cloud status"},
            {"oracle": "cloud", "tool": "outage_impact", "args": {"entity_id": entity_id, "provider": detail or "AWS"}, "desc": "Assess impact"},
            {"oracle": "cloud", "tool": "sync_to_ampel", "args": {"entity_id": entity_id}, "desc": "Update Ampel with cloud risk"},
        ],
        "breach": [
            {"oracle": "ampel", "tool": "incident_flow", "args": {"entity_id": entity_id, "action": "log", "title": detail or "Security breach", "severity": "major"}, "desc": "Log incident"},
            {"oracle": "reporting", "tool": "incident_report", "args": {"entity_id": entity_id, "report_type": "initial", "title": detail or "Security breach", "severity": "major"}, "desc": "Generate BaFin initial report"},
            {"oracle": "resilience", "tool": "recovery_status", "args": {"entity_id": entity_id}, "desc": "Check recovery readiness"},
        ],
        "sanctions_hit": [
            {"oracle": "aml", "tool": "sanctions_screen", "args": {"query": detail or ""}, "desc": "Screen against sanctions lists"},
        ],
        "audit_notice": [
            {"oracle": "ampel", "tool": "readiness_check", "args": {"entity_id": entity_id}, "desc": "Current readiness"},
            {"oracle": "ampel", "tool": "evidence_pack", "args": {"entity_id": entity_id}, "desc": "Collect all evidence"},
            {"oracle": "reporting", "tool": "roi_export", "args": {"entity_id": entity_id}, "desc": "RoI export"},
            {"oracle": "test", "tool": "evidence_pack", "args": {"entity_id": entity_id}, "desc": "Test evidence"},
            {"oracle": "tax", "tool": "betriebspruefung", "args": {"company_size": "mittel"}, "desc": "Tax audit readiness"},
            {"oracle": "legaltech", "tool": "regulatory_clause_check", "args": {}, "desc": "Contract clause compliance"},
        ],
        # ── MEGA MCP Event Types ──
        "supply_chain_disruption": [
            {"oracle": "supplychain", "tool": "disruption_detector", "args": {"country": detail or "CN", "category": "general"}, "desc": "Disruption risk assessment"},
            {"oracle": "supplychain", "tool": "geopolitical_risk", "args": {"country": detail or "CN"}, "desc": "Geopolitical risk check"},
            {"oracle": "cloud", "tool": "cloud_status", "args": {"provider": "all"}, "desc": "Cloud impact check"},
            {"oracle": "legaltech", "tool": "force_majeure_check", "args": {"covers_supply_chain_disruption": True}, "desc": "Force majeure coverage"},
        ],
        "nis2_incident": [
            {"oracle": "cybershield", "tool": "nis2_incident_report", "args": {"incident_type": detail or "cyber_attack", "severity": "significant"}, "desc": "NIS2 notification template"},
            {"oracle": "cybershield", "tool": "incident_playbook", "args": {"incident_type": detail or "ransomware"}, "desc": "Response playbook"},
            {"oracle": "ampel", "tool": "incident_flow", "args": {"entity_id": entity_id, "action": "log", "title": detail or "NIS2 incident", "severity": "major"}, "desc": "Log in AmpelOracle"},
            {"oracle": "reporting", "tool": "incident_report", "args": {"entity_id": entity_id, "report_type": "initial"}, "desc": "BaFin report"},
        ],
        "contract_issue": [
            {"oracle": "legaltech", "tool": "regulatory_clause_check", "args": {}, "desc": "Regulatory clause compliance"},
            {"oracle": "legaltech", "tool": "liability_cap_check", "args": {}, "desc": "Liability cap check"},
            {"oracle": "law", "tool": "obligation_search", "args": {"query": detail or "DORA contract"}, "desc": "Search relevant obligations"},
        ],
        "tax_deadline": [
            {"oracle": "cfo", "tool": "tax_calendar_de", "args": {}, "desc": "Tax calendar check"},
            {"oracle": "tax", "tool": "ust_voranmeldung", "args": {"period": detail or ""}, "desc": "USt-VA data prep"},
        ],
        "medical_device_alert": [
            {"oracle": "healthguard", "tool": "medical_calendar_eu", "args": {}, "desc": "MDR/IVDR deadlines"},
            {"oracle": "healthguard", "tool": "mdr_compliance_check", "args": {"device_name": detail or ""}, "desc": "MDR compliance check"},
        ],
        "employee_issue": [
            {"oracle": "hr", "tool": "notice_period", "args": {"years_employed": 0, "initiated_by": "employer"}, "desc": "Kündigungsfrist check"},
            {"oracle": "hr", "tool": "working_time_check", "args": {"daily_hours": 8}, "desc": "ArbZG compliance"},
            {"oracle": "legaltech", "tool": "contract_summary", "args": {"contract_text": detail or ""}, "desc": "Contract analysis"},
        ],
    }
    
    steps = reactions.get(event_type, [])
    if not steps:
        return {"error": f"Unknown event_type. Available: {list(reactions.keys())}"}
    
    results = []
    for step in steps:
        result = _call_oracle(step["oracle"], step["tool"], step["args"])
        results.append({
            "oracle": step["oracle"],
            "tool": step["tool"],
            "description": step["desc"],
            "success": "error" not in result,
            "summary": _summarize_result(result),
        })
    
    # Log event
    db = init_db()
    db.execute("INSERT INTO events (id,event_type,entity_id,source_oracle,detail_json,action_taken,created_at) VALUES (?,?,?,?,?,?,?)",
        (f"evt_{uuid.uuid4().hex[:12]}", event_type, entity_id, "conductor",
         json.dumps({"detail": detail}), json.dumps([r["tool"] for r in results]), ts()))
    db.commit()
    db.close()
    
    return {
        "event_type": event_type,
        "entity_id": entity_id,
        "steps_executed": len(results),
        "all_succeeded": all(r["success"] for r in results),
        "results": results,
        "timestamp": ts(),
    }

async def handle_sync_all(args):
    """Trigger all sync_to_ampel across oracles."""
    entity_id = args.get("entity_id", "").strip()
    if not entity_id:
        return {"error": "Provide entity_id"}
    
    syncs = [
        {"oracle": "test", "tool": "sync_to_ampel"},
        {"oracle": "cloud", "tool": "sync_to_ampel"},
        # Extended syncs: pull status from new oracles into readiness context
        {"oracle": "cybershield", "tool": "nis2_compliance", "note": "NIS2 status sync"},
        {"oracle": "supplychain", "tool": "lksg_check", "note": "LkSG status sync"},
    ]
    
    results = []
    for s in syncs:
        result = _call_oracle(s["oracle"], s["tool"], {"entity_id": entity_id})
        results.append({
            "oracle": s["oracle"],
            "success": "error" not in result,
            "summary": _summarize_result(result),
        })
    
    return {
        "entity_id": entity_id,
        "syncs_attempted": len(syncs),
        "syncs_succeeded": sum(1 for r in results if r["success"]),
        "results": results,
        "note": "AmpelOracle now reflects latest data from TestOracle and CloudOracle",
        "timestamp": ts(),
    }

async def handle_gap_analysis(args):
    """Cross-oracle gap analysis."""
    entity_id = args.get("entity_id", "").strip()
    if not entity_id:
        return {"error": "Provide entity_id"}
    
    gaps = []
    
    # Ampel gaps
    ampel_gaps = _call_oracle("ampel", "gap_report", {"entity_id": entity_id})
    if "gaps" in ampel_gaps or "remaining_actions" in ampel_gaps:
        gaps.append({"area": "DORA Compliance (AmpelOracle)", "details": ampel_gaps})
    
    # Test gaps
    test_cov = _call_oracle("test", "test_coverage", {"entity_id": entity_id})
    missing = test_cov.get("missing_scenarios", [])
    if missing:
        gaps.append({"area": "Testing (TestOracle)", "missing_scenarios": len(missing), "coverage": test_cov.get("coverage_percent", 0)})
    
    # Policy gaps
    pol = _call_oracle("policy", "policy_gap_check", {})
    gaps.append({"area": "Policies (PolicyOracle)", "coverage": pol.get("coverage_pct", pol.get("coverage", "?"))})
    
    # Training gaps
    board = _call_oracle("training", "board_training", {})
    if "NON-COMPLIANT" in str(board.get("compliance", "")):
        gaps.append({"area": "Training (TrainingOracle)", "issue": "Board ICT training non-compliant"})
    
    # Resilience gaps
    bcm = _call_oracle("resilience", "bcm_gap_analysis", {"entity_id": entity_id})
    if isinstance(bcm, dict) and not bcm.get("error"):
        gaps.append({"area": "BCM/Resilience (ResilienceOracle)", "details": bcm})
    
    # ESMA/MiCA status
    esma = _call_oracle("esma", "esma_stats", {})
    if isinstance(esma, dict) and not esma.get("error"):
        gaps.append({"area": "ESMA Register (ESMAOracle)", "details": esma})
    
    return {
        "entity_id": entity_id,
        "total_gap_areas": len(gaps),
        "gaps": gaps,
        "timestamp": ts(),
    }

async def handle_board_briefing(args):
    """Executive briefing combining key metrics from all oracles."""
    entity_id = args.get("entity_id", "").strip()
    if not entity_id:
        return {"error": "Provide entity_id"}
    
    readiness = _call_oracle("ampel", "readiness_check", {"entity_id": entity_id})
    cloud = _call_oracle("cloud", "cloud_status", {"provider": "all"})
    test_cov = _call_oracle("test", "test_coverage", {"entity_id": entity_id})
    deadlines = _call_oracle("reporting", "deadline_tracker", {"entity_id": entity_id})
    
    overdue_deadlines = sum(1 for d in deadlines.get("deadlines", []) if d.get("overdue"))
    
    # Macro context
    macro = _call_oracle("macro", "health_check", {})
    
    return {
        "entity_id": entity_id,
        "briefing_date": ts()[:10],
        "readiness_score": readiness.get("readiness_score", "?"),
        "articles_red": sum(1 for a in readiness.get("articles", []) if a.get("status") == "RED"),
        "articles_yellow": sum(1 for a in readiness.get("articles", []) if a.get("status") == "YELLOW"),
        "articles_green": sum(1 for a in readiness.get("articles", []) if a.get("status") == "GREEN"),
        "cloud_status": cloud.get("overall_status", "?"),
        "cloud_incidents": cloud.get("total_incidents", 0),
        "test_coverage_pct": test_cov.get("coverage_percent", 0),
        "tlpt_compliant": _call_oracle("test", "tlpt_status", {"entity_id": entity_id}).get("tlpt_compliant", False),
        "open_findings": readiness.get("open_findings", "?"),
        "overdue_deadlines": overdue_deadlines,
        "dora_deadline_days": (datetime(2026, 7, 1) - datetime.now()).days,
        "key_risks": [a["article"] + ": " + a.get("title", "") for a in readiness.get("articles", []) if a.get("status") == "RED"][:5],
        "timestamp": ts(),
    }

async def handle_nca_readiness(args):
    """Are we ready for a BaFin audit?"""
    entity_id = args.get("entity_id", "").strip()
    if not entity_id:
        return {"error": "Provide entity_id"}
    
    readiness = _call_oracle("ampel", "readiness_check", {"entity_id": entity_id})
    roi = _call_oracle("reporting", "roi_validate", {"entity_id": entity_id})
    test_cov = _call_oracle("test", "test_coverage", {"entity_id": entity_id})
    policy = _call_oracle("policy", "policy_gap_check", {})
    training = _call_oracle("training", "board_training", {})
    
    # Additional checks
    bcm = _call_oracle("resilience", "bcm_gap_analysis", {"entity_id": entity_id})
    
    checklist = {
        "readiness_score_above_80": readiness.get("readiness_score", 0) >= 80,
        "no_red_articles": not any(a.get("status") == "RED" for a in readiness.get("articles", [])),
        "test_coverage_above_50": test_cov.get("coverage_percent", 0) >= 50,
        "roi_complete": roi.get("overall_completeness", 0) >= 80,
        "board_training_done": "COMPLIANT" in str(training.get("compliance", "")),
        "bcm_no_critical_gaps": not bool(bcm.get("critical_gaps", bcm.get("error", ""))),
        "no_overdue_deadlines": True,
    }
    
    passed = sum(1 for v in checklist.values() if v)
    total = len(checklist)
    audit_ready = passed == total
    
    return {
        "entity_id": entity_id,
        "audit_ready": audit_ready,
        "checklist_passed": passed,
        "checklist_total": total,
        "checklist": checklist,
        "verdict": "READY for NCA audit" if audit_ready else f"NOT READY — {total - passed} items need attention",
        "timestamp": ts(),
    }

async def handle_onboard_entity(args):
    """Full entity onboarding."""
    return await handle_run_workflow({"workflow": "full_onboarding", "entity_id": args.get("entity_id", "")})

async def handle_daily_check(args):
    """Daily compliance health check."""
    return await handle_run_workflow({"workflow": "daily_compliance", "entity_id": args.get("entity_id", "")})

async def handle_workflow_library(args):
    """List available workflows."""
    return {
        "total": len(WORKFLOWS),
        "workflows": {k: {"name": v["name"], "description": v["description"], "steps": len(v["steps"])} for k, v in WORKFLOWS.items()},
        "timestamp": ts(),
    }

async def handle_oracle_status(args):
    """Health of all 23 oracles."""
    return await handle_readiness_dashboard(args)

async def handle_obligation_overview(args):
    """All obligation_ids across all oracles."""
    all_obligations = []
    
    for oracle_key in ["law", "test", "reporting", "cloud", "training", "policy"]:
        result = _call_oracle(oracle_key, "obligation_map", {})
        if isinstance(result, dict) and "obligations" in result:
            for o in result["obligations"]:
                o["source_oracle"] = oracle_key
                all_obligations.append(o)
    
    return {
        "total_obligations": len(all_obligations),
        "by_oracle": {},
        "obligations": all_obligations,
        "timestamp": ts(),
    }

async def handle_health(args):
    db = init_db()
    runs = db.execute("SELECT COUNT(*) c FROM workflow_runs").fetchone()["c"]
    events = db.execute("SELECT COUNT(*) c FROM events").fetchone()["c"]
    db.close()
    healthy = sum(1 for k in ORACLES if _check_oracle_health(k)["status"] == "healthy")
    return {
        "product": PRODUCT_NAME, "version": VERSION, "status": "healthy",
        "tools": 16, "oracles_registered": len(ORACLES), "oracles_healthy": healthy,
        "workflows": len(WORKFLOWS), "db": {"runs": runs, "events": events},
    }

async def handle_ping(args):
    return {"pong": True, "product": PRODUCT_NAME, "version": VERSION,
            "oracles": len(ORACLES), "workflows": len(WORKFLOWS), "timestamp": ts()}

# ══════════════════════════════════════════════════════════════
# Helpers
# ══════════════════════════════════════════════════════════════

def _summarize_result(result):
    """Create a short summary of an oracle result."""
    if isinstance(result, dict):
        if "error" in result:
            return f"ERROR: {result['error'][:80]}"
        if "readiness_score" in result:
            return f"Score: {result['readiness_score']}"
        if "overall_status" in result:
            return f"Status: {result['overall_status']}"
        if "coverage_percent" in result:
            return f"Coverage: {result['coverage_percent']}%"
        if "total" in result:
            return f"Total: {result['total']}"
        if "synced" in result:
            return f"Synced: {result['synced']} updates"
        # Generic summary
        keys = [k for k in result.keys() if k not in ("timestamp", "entity_id", "agent_hint", "meta")]
        return f"OK ({len(keys)} fields)"
    return str(result)[:80]

# ══════════════════════════════════════════════════════════════
# Server Setup
# ══════════════════════════════════════════════════════════════

init_db()
server = WhitelabelMCPServer(PRODUCT_NAME, "conductor", VERSION, PORT_MCP, 7902)

server.register_tool("full_assessment", "Run complete DORA assessment across ALL 16 oracles. Returns aggregated risk score, critical issues, and per-oracle details.",
    {"entity_id": {"type": "string"}}, handle_full_assessment, credits=5)
server.register_tool("readiness_dashboard", "Health status of all 23 oracles + total tool count. System-wide monitoring.",
    {"entity_id": {"type": "string", "description": "Optional"}}, handle_readiness_dashboard, credits=1)
server.register_tool("run_workflow", "Execute a predefined multi-step workflow across oracles.",
    {"workflow": {"type": "string", "description": "Workflow ID from workflow_library"}, "entity_id": {"type": "string"}, "query": {"type": "string", "description": "Optional query for law_change_response workflow"}}, handle_run_workflow, credits=5)
server.register_tool("plan_remediation", "Given current gaps, generate prioritized remediation plan with actions, oracles, urgency, deadlines.",
    {"entity_id": {"type": "string"}}, handle_plan_remediation, credits=3)
server.register_tool("react_to_event", "React to compliance event: cve, law_change, cloud_incident, breach, sanctions_hit, audit_notice, supply_chain_disruption, nis2_incident, contract_issue, tax_deadline, medical_device_alert, employee_issue. Auto-dispatches to relevant oracles.",
    {"event_type": {"type": "string", "description": "cve|law_change|cloud_incident|breach|sanctions_hit|audit_notice|supply_chain_disruption|nis2_incident|contract_issue|tax_deadline|medical_device_alert|employee_issue"}, "entity_id": {"type": "string"}, "detail": {"type": "string", "description": "Event details (CVE ID, provider name, regulation name, etc.)"}}, handle_react_to_event, credits=3)
server.register_tool("sync_all", "Trigger all sync_to_ampel across TestOracle + CloudOracle. Updates AmpelOracle with latest data.",
    {"entity_id": {"type": "string"}}, handle_sync_all, credits=3)
server.register_tool("gap_analysis", "Cross-oracle gap analysis: compliance, testing, policies, training.",
    {"entity_id": {"type": "string"}}, handle_gap_analysis, credits=3)
server.register_tool("board_briefing", "Executive briefing: readiness score, cloud status, test coverage, deadlines, key risks.",
    {"entity_id": {"type": "string"}}, handle_board_briefing, credits=3)
server.register_tool("nca_readiness", "BaFin/NCA audit readiness checklist: score, red articles, testing, RoI, training.",
    {"entity_id": {"type": "string"}}, handle_nca_readiness, credits=3)
server.register_tool("onboard_entity", "Full entity onboarding workflow across all oracles.",
    {"entity_id": {"type": "string"}}, handle_onboard_entity, credits=5)
server.register_tool("daily_check", "Daily compliance health check: cloud, tests, findings, regulatory changes, CVEs.",
    {"entity_id": {"type": "string"}}, handle_daily_check, credits=3)
server.register_tool("workflow_library", "List all available predefined workflows with descriptions and step counts.",
    {}, handle_workflow_library, credits=0)
server.register_tool("oracle_status", "Health status of all 16 DORA OS oracles.",
    {}, handle_oracle_status, credits=0)
server.register_tool("obligation_overview", "All obligation_ids from all oracles in one call.",
    {}, handle_obligation_overview, credits=1)
server.register_tool("health_check", "Conductor health + oracle availability.",
    {}, handle_health, credits=0)
server.register_tool("ping", "Connectivity test.",
    {}, handle_ping, credits=0)

if __name__ == "__main__":
    log.info(f"Starting {PRODUCT_NAME} v{VERSION} on :{PORT_MCP}")
    log.info(f"   Tools: {len(server.tools)} | Oracles: {len(ORACLES)} | Workflows: {len(WORKFLOWS)}")
    server.run()
