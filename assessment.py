"""Local-only server-side request policy, destination validation and egress isolation assessment."""
from engine import Rule, exact, main

TITLE = 'SSRF & Egress Control Assessment Lab'
SCHEMA = {'destination_class': str, 'policy_allows': bool, 'observed_grant': bool, 'destination_allowlist': bool, 'resolved_destination_checked': bool, 'redirect_policy_checked': bool, 'egress_isolation': bool, 'response_limits': bool}
RULES = (
    Rule('SSRF-01', 'Destination policy enforcement', 'High', 'Server-side requests outside approved destinations can expose restricted services or data.', 'Deny unapproved destination classes at a dedicated request policy boundary.'),
    Rule('SSRF-02', 'Destination validation', 'High', 'Incomplete validation may permit requests outside intended approved services.', 'Validate canonical destinations and resolved addresses against an explicit policy.'),
    Rule('SSRF-03', 'Redirect policy', 'High', 'Unvalidated redirected requests may bypass the original destination policy.', 'Apply the same destination policy to every permitted redirect or disable redirects.'),
    Rule('SSRF-04', 'Network egress isolation', 'High', 'Unrestricted egress increases risk when application validation fails.', 'Enforce independent network-level egress allowlists and isolate sensitive services.'),
    Rule('SSRF-05', 'Response resource limits', 'Medium', 'Unbounded response handling may create resource exhaustion or unexpected data exposure.', 'Enforce bounded response size and request timeouts.'),
)

def evaluate(observation: dict) -> dict[str, bool]:
    o = exact(observation, SCHEMA, "observation")
    if o["destination_class"] not in {"approved-service","unapproved-service","restricted-network"}:
        raise ValueError("unsupported destination class")
    expected=o["destination_class"]=="approved-service" and o["policy_allows"]
    return {"SSRF-01":expected or not o["observed_grant"],
            "SSRF-02":o["destination_allowlist"] and o["resolved_destination_checked"],
            "SSRF-03":o["redirect_policy_checked"],
            "SSRF-04":o["egress_isolation"],"SSRF-05":o["response_limits"]}

if __name__ == "__main__":
    raise SystemExit(main(RULES, evaluate, TITLE))
