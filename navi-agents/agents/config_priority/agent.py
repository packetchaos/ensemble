"""Configuration Priority — ranks every failed audit check with a VPR-style 0–10 rating.

Compliance Overview says what fails; Configuration Priority says which failure to fix first.
Each failed check × asset gets a Configuration Priority Rating (CPR) from four visible parts —
how bad the setting is (STIG CAT or control class), whether the ATT&CK technique it enables is
being exploited (baseline prevalence + CISA KEV + open KEV findings in navi.db), the asset's
exposure, and its business criticality. Read-only; core.config_priority does the work.
"""
from core import config_priority as _cp
from core.agents.base import Agent


class ConfigPriorityAgent(Agent):
    id = "config_priority"
    name = "Configuration Priority"
    icon = "📐"
    description = ("Configuration Priority — a VPR-style 0–10 rating for every failed audit check: severity "
                   "(STIG CAT / control class), ATT&CK threat (baseline + CISA KEV + open KEV in navi.db), "
                   "asset exposure and criticality. Fix leverage per control, worst-first assets, a risk-weighted "
                   "benchmark score, and Config Priority tags.")

    def summary(self):
        k = (self.result or {}).get("kpi") or {}
        ab = k.get("assets_by_band") or {}
        return {"failed": k.get("failed"), "critical_assets": ab.get("Critical"), "high_assets": ab.get("High"),
                "weighted_pct": k.get("weighted_pct")}

    def _run(self, db_path=None, **kwargs):
        return _cp.overview(path=db_path)
