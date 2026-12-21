"""Compliance Routes — every audit control gets an owner, assigned by route.

The Exposure Routes model for compliance: a route groups controls (benchmark, control, framework
control, ATT&CK technique, ATT&CK tactic, exposure class) and owning a route owns every control
on it. Read-only here; core.compliance_routes does the work and api.py holds the gated tag write.
"""
from core import compliance_routes as _cr
from core.agents.base import Agent


class ComplianceRoutesAgent(Agent):
    id = "compliance_routes"
    name = "Compliance Routes"
    icon = "🗂️"
    description = ("Compliance Routes — group audit controls into routes (benchmark, control, framework control, "
                   "ATT&CK technique and tactic, exposure class) and give every control an owner: Control Owner : "
                   "<route>: <owner> on every asset the route's controls run on. Coverage of controls and failing "
                   "results, the gaps to close first, an ownership Sankey and the Ownerless Risk assets.")

    def summary(self):
        k = (self.result or {}).get("kpi") or {}
        return {"controls": k.get("controls"), "controls_owned": k.get("controls_owned"),
                "failed_unowned": k.get("failed_unowned"), "ownerless": k.get("ownerless")}

    def _run(self, db_path=None, **kwargs):
        return _cr.public(_cr.build(path=db_path))
