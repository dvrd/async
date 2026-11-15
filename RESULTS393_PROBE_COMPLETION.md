# Stream-probe fixture retirement correction — OKAMI-393

The unchanged24292bf scheduler reproduced the old probe fixture failure:
`wait_idle` returned with an IO-waiting task, while the controller assumed on_done
had run and closed its peer. Strict done/payload assertions failed. A second
controlled diagnostic identified mode3 expecting Closed immediately after peer
close, although the one-shot kernel probe still correctly returned Empty because
FIN had not arrived. These are test preconditions, not scheduler defects.

Each zero-initialized Probe_Node now owns a completion semaphore posted by its
existing on_done callback. Callers wait at most1s for real completion and then
wait_idle before peer close or stack reuse. On timeout the helper shuts down and
joins the runtime before returning; no borrowed node is freed while IO remains.
Original5s/10s fixture limits, exact payload, no-allocation/readiness checks,
strict Closed/error results and once-only retirement assertions remain.

EOF preconditions use event-driven Read readiness. Empty with wait_stream.Pending
parks; a cached Read hint may legitimately yield None, so that state yields once
through the scheduler rather than parking unarmed or spinning on recv. Modes1/2/8
share the same valid readiness transition. Unexpected Data/errors still fail.

Five probe cases pass with the OLD scheduler and corrected fixture on the verified
Core2e8 Darwin SDK. A new controlled no-data case seeds a cached Read hint, reaches
a real pending read, times out its completion wait, and verifies joined runtime,
one on_done and retired socket ownership before freeing its stack/peer. The
scheduler elapsed-budget candidate is deliberately excluded from this commit.

Evidence is in evidence/probe-completion-20261115. The first broad local compiler
wrapper timed out and left its test child; that exact owned executable was verified
and terminated, and no owned process remained. Subsequent proofs use bounded
owned group/leader cleanup. This operational failure is retained, not a runtime
pass or an assertion relaxation. Instrumented and consumer checks follow in the
separate scheduler candidate. No Mesa adoption, external traffic or push occurred.
