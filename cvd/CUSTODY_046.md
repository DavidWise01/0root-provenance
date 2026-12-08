# CVD 046 — SEE IN / SEE OUT

Each signed entry binds a succession, ordinal, previous entry digest, input commitment, output commitment and authorization identity. Verification requires independently supplied genesis and current tip pins, exact input/output continuity, valid signatures and unique authorization IDs. Read-only reconciliation requires the exact current entry, not merely a historical match.

This is a journal verifier, not an atomic append or crash-recovery engine. Entries and authorization IDs are synthetic in the tests; the verifier does not derive them from actual CVD-045 authorizations or independently observe a live transaction. Temporary file readback is not a hard-crash test. A separately protected tip and actual transaction integration are required. Production finality remains HOLD.
