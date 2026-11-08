# Scoped offload job accounting — OKAMI-122 candidate

This is the offload integration slice, not full cross-library issue acceptance.
Core dependencies: the retained hierarchy kernel and charged allocator, integrated
locally in parent/Odin as ea7b8ebb5 and b7dc443a2 after the arena repair80022ba6a.

Sixteen strict ASan and TSan public tests pass on Darwin arm64 with the matching
repository compiler and LLVM22. They include the existing ten lifecycle/concurrency
regressions plus six scoped cases. Two independent fixed pools share one global
job ceiling despite free metadata slots; rejection preserves both input owners.
Operation/connection/global bytes and queued/running/held counts stay reserved
when owners cancel/release and their scope handles retire. Shutdown drains skipped
queued work; retained results hold their reservation until actual disposal.

Scope metadata free callbacks reenter pool.stats, proving final scope retirement
occurs outside the pool mutex. Allocation/thread startup failures release the
retained pool-scope owner. Real heap tracking reaches zero after every complete
fixture; no request/runtime storage or test-arena rollback supplies lifetime.
Per-call temporary arenas use charged backing when a job has a scope, and remain
charged across owner release until Work.run actually returns.

Legacy init/submit callable procedure types and Work/Config layouts remain
unchanged. New init_scoped/submit_scoped select explicit accounting. Scoped context.allocator and its temporary arena use managed backing. A result
retains its creating allocator through its allocation reference until final free,
even after Work.run and the original scope owners retire. Unmanaged legacy calls
retain their configured allocator. Persistent inputs use an explicit managed owner
or accurate unmanaged_bytes declaration.
Opaque host caches and C-internal allocation are outside inferred accounting.

Representative command from shared/:

```sh
PATH=/opt/homebrew/opt/llvm@22/bin:$PATH ../odin test \
  .webtools-worktrees/budgets122/shared/async/offload/tests \
  -sanitize:address -vet -warnings-as-errors -thread-count:1 \
  -define:ODIN_TEST_THREADS=1 -define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true \
  -out:/tmp/budgets122-offload-address
```

Repeat with thread sanitizer. Earlier isolated commands used ODIN_ROOT pointing
to budgets122/odin; those core sources match the integrated dependency hashes.
Exact source/compiler/log receipts are in the owning continuation workspace at
budgets122/evidence/offload/. No push, application migration, performance or other
platform runtime certification is claimed.
