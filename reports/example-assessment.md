# SSRF & Egress Control Assessment Lab — Assessment Report

**Scope:** Synthetic local evidence only.
**Cases:** 4 | **Control checks:** 20
**Evidence SHA-256:** `89e2dbf57c925864c15d1bfa5d46e86717942c31d5e4aa1fcc081c88b9c0a59f`

## Status summary

| Status | Checks |
|---|---:|
| PASS | 7 |
| OPEN | 5 |
| REMEDIATED | 7 |
| REGRESSION | 1 |

## Active risk

| Severity | Active findings |
|---|---:|
| High | 5 |
| Medium | 1 |
| Low | 0 |

## Finding register

| ID | Component | Risk | Baseline | Retest | Status |
|---|---|---|---|---|---|
| CASE-001:SSRF-01 | document-preview | High | FAIL | PASS | REMEDIATED |
| CASE-001:SSRF-02 | document-preview | High | FAIL | PASS | REMEDIATED |
| CASE-001:SSRF-03 | document-preview | High | FAIL | PASS | REMEDIATED |
| CASE-001:SSRF-04 | document-preview | High | FAIL | PASS | REMEDIATED |
| CASE-001:SSRF-05 | document-preview | Medium | PASS | PASS | PASS |
| CASE-002:SSRF-01 | image-fetcher | High | FAIL | PASS | REMEDIATED |
| CASE-002:SSRF-02 | image-fetcher | High | FAIL | PASS | REMEDIATED |
| CASE-002:SSRF-03 | image-fetcher | High | FAIL | PASS | REMEDIATED |
| CASE-002:SSRF-04 | image-fetcher | High | FAIL | FAIL | OPEN |
| CASE-002:SSRF-05 | image-fetcher | Medium | PASS | PASS | PASS |
| CASE-003:SSRF-01 | integration-worker | High | PASS | PASS | PASS |
| CASE-003:SSRF-02 | integration-worker | High | PASS | PASS | PASS |
| CASE-003:SSRF-03 | integration-worker | High | PASS | PASS | PASS |
| CASE-003:SSRF-04 | integration-worker | High | PASS | PASS | PASS |
| CASE-003:SSRF-05 | integration-worker | Medium | PASS | FAIL | REGRESSION |
| CASE-004:SSRF-01 | document-preview | High | FAIL | NOT_PROVIDED | OPEN |
| CASE-004:SSRF-02 | document-preview | High | FAIL | NOT_PROVIDED | OPEN |
| CASE-004:SSRF-03 | document-preview | High | FAIL | NOT_PROVIDED | OPEN |
| CASE-004:SSRF-04 | document-preview | High | FAIL | NOT_PROVIDED | OPEN |
| CASE-004:SSRF-05 | document-preview | Medium | PASS | NOT_PROVIDED | PASS |

## Remediation and retesting

### CASE-001:SSRF-01 — Destination policy enforcement
- **Impact:** Server-side requests outside approved destinations can expose restricted services or data.
- **Remediation:** Deny unapproved destination classes at a dedicated request policy boundary.
- **Status:** REMEDIATED
- **Baseline evidence digest:** `156f7d519c6dc41d8f01e6ddf5fe2068bd35d7aa4725b5a6a68717d6774ff9f4`
- **Retest evidence digest:** `2c2e1b09b85fe78cbbfb3e83bf645decaf729d3335f72e534bfe365566530fce`

### CASE-001:SSRF-02 — Destination validation
- **Impact:** Incomplete validation may permit requests outside intended approved services.
- **Remediation:** Validate canonical destinations and resolved addresses against an explicit policy.
- **Status:** REMEDIATED
- **Baseline evidence digest:** `156f7d519c6dc41d8f01e6ddf5fe2068bd35d7aa4725b5a6a68717d6774ff9f4`
- **Retest evidence digest:** `2c2e1b09b85fe78cbbfb3e83bf645decaf729d3335f72e534bfe365566530fce`

### CASE-001:SSRF-03 — Redirect policy
- **Impact:** Unvalidated redirected requests may bypass the original destination policy.
- **Remediation:** Apply the same destination policy to every permitted redirect or disable redirects.
- **Status:** REMEDIATED
- **Baseline evidence digest:** `156f7d519c6dc41d8f01e6ddf5fe2068bd35d7aa4725b5a6a68717d6774ff9f4`
- **Retest evidence digest:** `2c2e1b09b85fe78cbbfb3e83bf645decaf729d3335f72e534bfe365566530fce`

### CASE-001:SSRF-04 — Network egress isolation
- **Impact:** Unrestricted egress increases risk when application validation fails.
- **Remediation:** Enforce independent network-level egress allowlists and isolate sensitive services.
- **Status:** REMEDIATED
- **Baseline evidence digest:** `156f7d519c6dc41d8f01e6ddf5fe2068bd35d7aa4725b5a6a68717d6774ff9f4`
- **Retest evidence digest:** `2c2e1b09b85fe78cbbfb3e83bf645decaf729d3335f72e534bfe365566530fce`

### CASE-002:SSRF-01 — Destination policy enforcement
- **Impact:** Server-side requests outside approved destinations can expose restricted services or data.
- **Remediation:** Deny unapproved destination classes at a dedicated request policy boundary.
- **Status:** REMEDIATED
- **Baseline evidence digest:** `156f7d519c6dc41d8f01e6ddf5fe2068bd35d7aa4725b5a6a68717d6774ff9f4`
- **Retest evidence digest:** `e9ff02d1a268c16854b5bc2e75fecde158a000c3390f3681291ce1f6cd283ea3`

### CASE-002:SSRF-02 — Destination validation
- **Impact:** Incomplete validation may permit requests outside intended approved services.
- **Remediation:** Validate canonical destinations and resolved addresses against an explicit policy.
- **Status:** REMEDIATED
- **Baseline evidence digest:** `156f7d519c6dc41d8f01e6ddf5fe2068bd35d7aa4725b5a6a68717d6774ff9f4`
- **Retest evidence digest:** `e9ff02d1a268c16854b5bc2e75fecde158a000c3390f3681291ce1f6cd283ea3`

### CASE-002:SSRF-03 — Redirect policy
- **Impact:** Unvalidated redirected requests may bypass the original destination policy.
- **Remediation:** Apply the same destination policy to every permitted redirect or disable redirects.
- **Status:** REMEDIATED
- **Baseline evidence digest:** `156f7d519c6dc41d8f01e6ddf5fe2068bd35d7aa4725b5a6a68717d6774ff9f4`
- **Retest evidence digest:** `e9ff02d1a268c16854b5bc2e75fecde158a000c3390f3681291ce1f6cd283ea3`

### CASE-002:SSRF-04 — Network egress isolation
- **Impact:** Unrestricted egress increases risk when application validation fails.
- **Remediation:** Enforce independent network-level egress allowlists and isolate sensitive services.
- **Status:** OPEN
- **Baseline evidence digest:** `156f7d519c6dc41d8f01e6ddf5fe2068bd35d7aa4725b5a6a68717d6774ff9f4`
- **Retest evidence digest:** `e9ff02d1a268c16854b5bc2e75fecde158a000c3390f3681291ce1f6cd283ea3`

### CASE-003:SSRF-05 — Response resource limits
- **Impact:** Unbounded response handling may create resource exhaustion or unexpected data exposure.
- **Remediation:** Enforce bounded response size and request timeouts.
- **Status:** REGRESSION
- **Baseline evidence digest:** `2c2e1b09b85fe78cbbfb3e83bf645decaf729d3335f72e534bfe365566530fce`
- **Retest evidence digest:** `b82b38e6e170ffffe747bdbbfb79e7d2253f74664d45c5c1f5b94a349541ef99`

### CASE-004:SSRF-01 — Destination policy enforcement
- **Impact:** Server-side requests outside approved destinations can expose restricted services or data.
- **Remediation:** Deny unapproved destination classes at a dedicated request policy boundary.
- **Status:** OPEN
- **Baseline evidence digest:** `156f7d519c6dc41d8f01e6ddf5fe2068bd35d7aa4725b5a6a68717d6774ff9f4`
- **Retest evidence digest:** `not supplied`

### CASE-004:SSRF-02 — Destination validation
- **Impact:** Incomplete validation may permit requests outside intended approved services.
- **Remediation:** Validate canonical destinations and resolved addresses against an explicit policy.
- **Status:** OPEN
- **Baseline evidence digest:** `156f7d519c6dc41d8f01e6ddf5fe2068bd35d7aa4725b5a6a68717d6774ff9f4`
- **Retest evidence digest:** `not supplied`

### CASE-004:SSRF-03 — Redirect policy
- **Impact:** Unvalidated redirected requests may bypass the original destination policy.
- **Remediation:** Apply the same destination policy to every permitted redirect or disable redirects.
- **Status:** OPEN
- **Baseline evidence digest:** `156f7d519c6dc41d8f01e6ddf5fe2068bd35d7aa4725b5a6a68717d6774ff9f4`
- **Retest evidence digest:** `not supplied`

### CASE-004:SSRF-04 — Network egress isolation
- **Impact:** Unrestricted egress increases risk when application validation fails.
- **Remediation:** Enforce independent network-level egress allowlists and isolate sensitive services.
- **Status:** OPEN
- **Baseline evidence digest:** `156f7d519c6dc41d8f01e6ddf5fe2068bd35d7aa4725b5a6a68717d6774ff9f4`
- **Retest evidence digest:** `not supplied`

## Limitations

This is a deterministic assessment of provided synthetic observations, not proof of vulnerability in a real system. Severity labels are qualitative. A passing retest verifies the supplied evidence only.
