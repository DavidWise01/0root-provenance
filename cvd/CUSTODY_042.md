# CVD 042 — Enrollment succession

Each epoch binds its succession, ordinal, exact predecessor digest and two public keys. Genesis is pinned independently. Both previous keys approve each successor. Removed keys cannot return. Historical lookup validates the complete history against an independently supplied exact retained tip before returning historical keys.

The verifier does not advance the external tip, prove possession of newly enrolled private keys, or integrate rotation into the CVD-041 admission path. The caller must independently retain the latest tip, authenticate custody operators, and enforce current-epoch keys for new admissions. Production custody remains HOLD. Lean models the rotation implications, not the cryptographic implementation.

Tests cover valid rotation, stale signed history, missing approval, revoked key reuse, ancestry substitution, wrong approver and wrong tip digest. See CI for actual results.
