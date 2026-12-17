# Working on async

Beautiful is better than ugly.
Explicit is better than implicit.
Simple is better than complex.
Complex is better than complicated.
Flat is better than nested.
Sparse is better than dense.
Readability counts.
Special cases aren't special enough to break the rules.
Although practicality beats purity.
Errors should never pass silently.
Unless explicitly silenced.
In the face of ambiguity, refuse the temptation to guess.
There should be one-- and preferably only one --obvious way to do it.
Although that way may not be obvious at first unless you're Dutch.
Now is better than never.
Although never is often better than *right* now.
If the implementation is hard to explain, it's a bad idea.
If the implementation is easy to explain, it may be a good idea.
Namespaces are one honking great idea -- let's do more of those!

our style is available in `TIGER_STYLE.md`

async is the task scheduler, reactor, sockets, TLS bridge and offload pool used by the Saba web server. The runtime (scheduler, reactor, sockets, resolver) lives in `shared:async/runtime` (`src/runtime`) and `shared:async` re-exports the names a consumer needs from it (the internals stay public in `shared:async/runtime`). It also carries the protocol modules built on them: `tls`, `quic`, `http`, `websocket`, `compress`, `budget` (resource scopes and the allocator that charges them) and `owned` (owned byte chunks and queues), each imported as `shared:async/<module>`. This file describes how a change travels from a worktree to a published version.

```
worktree branch ──rebase, fast-forward──▶ develop ──pull request, merge commit──▶ main ──workflow──▶ vMAJOR.MINOR.PATCH
```

## Before you start

- Packages under `src/` are capsules with layers (`docs/architecture.md`); `task test` fails on an import that breaks them.
- Consumers such as Saba and surf import `shared:async` alone: the root re-exports what they need and composes the capsules into facades, up to one HTTP server (`src/server.odin`) and one HTTP client (`src/client.odin`). A name a consumer needs belongs in the root, not in a new `shared:async/<package>` import. `tests/e2e/consumer/` is a consumer program; `task test` fails when it imports `shared:async/<package>` or reaches into `src/`. `docs/migration.md` lists what Saba and surf still import.
- The API rules (nothing public is made private; the root covers the common case) are in `docs/architecture.md`; the README is the consumer's entry point.
- Write no comments, of any kind, in the code (the C, Go, Rust and Python test programs included), the build files or the workflows. The code explains itself through names, structure and assertions, and a commit message carries the why. `task style:check` fails on any comment, and `task style` removes them.
- Never make a procedure, type, constant or file private (`@(private)`, `@(private="file")`). It has no benefit and only brings problems: tests and hosts lose access, code gets duplicated to work around it, and the next change has to undo it. If a name is confusing, rename, move or document it; never hide it. This covers `src/`, `tests/` and `tools/`, and `task style:check` enforces it in all three.
- The code style is `TIGER_STYLE.md` as this repository applies it. `task style:check` (which `task test` runs) checks part of it on `src/`: no comments (in `tests/` and `tools/` too), no `@(private)`, a `||` guard one clause per line, spaced single-line braces, the blank-line rules and lines of at most 100 columns (`tools/harness/style.odin`); `task style` rewrites a file into that subset, except the line wrapping, which is written by hand. Its private check also covers `tests/` and `tools/`, and under `tests/` it also checks that a thread made to free itself (`thread.run*`, `self_cleanup`, or `.Self_Cleanup`) starts only in a helper listed in `STYLE_DETACH_HELPERS` (`e2e_detach` in the e2e suite), which makes it with the heap allocator so a test's tracked allocator never counts it as a leak; a new helper is added to that list, with a test that proves it. The 70-line function limit is guidance for new code and is not checked.
- The library builds only against the Odin fork at `~/dev/oss/Odin`. `odin` on `PATH` must be that compiler, or set `ODIN` to it. The modules still take `core:net` (including its `Async_Connection` types), `core:crypto/x509` and `core:encoding/pem` from the fork, which changes often, uncommitted work included: when a suite stops compiling, look at the fork's `core/net` first.
- Change only this repository. The fork, Saba, surf and other projects have their own owners: describe a change they need instead of making it.
- `task test` runs every suite. `docs/testing.md` explains the layout and the narrower runs (`task test:odin -- --package tls`, `--unit`, `--integration`, `--e2e`).
- `ODIN_COMMIT` records the fork commit that CI tests with. When the fork moves and the suites pass against it, run `task odin:pin` and commit `ODIN_COMMIT` with the change.
- `docs/releases.md` is the short version of the release rules below.

## 1. Work in a worktree

Do not edit the main checkout, which stays on `develop`. Create one worktree per piece of work, beside the repository and branched from the current `develop`. A batch of fixes, such as the findings of one review, shares a single worktree with one commit per fix:

```sh
git fetch origin
git worktree add ../async-<topic> -b <topic> origin/develop
cd ../async-<topic>
```

Keep worktrees outside the repository directory: the test harness stages a copy of the whole checkout, so a worktree inside it would be copied with it.

In the worktree:

1. Make the change. Every behavior change needs a test. Every source file has exactly one unit test file (`tests/unit/<source>_test.odin` for the root package, `tests/unit/<package>/<source>_test.odin` otherwise), and a unit test does no real I/O. In-package tests that use sockets, threads or processes go in `tests/integration/<package>/internal/`, tests over a capsule's public names in `tests/integration/<package>/`, tests over the root package's public API in `tests/e2e/async/`, and fixtures in `tests/testdata/<area>/` (`docs/testing.md`).
2. Run `task test` and read the result. A test that fails only sometimes is a finding: reproduce it on an untouched `develop` before deciding whether your change caused it.
3. Commit with a conventional subject, because the subjects choose the next version (see the table in step 3). Explain why in the body.

Commit messages, tag messages, pull request descriptions and files carry no tool attribution: no `Co-Authored-By` trailer and no "generated with" line.

## 2. Merge into develop

`develop` has a linear history. Bring the branch up to date, then fast-forward `develop` to it from the main checkout:

```sh
# in the worktree
git fetch origin
git rebase origin/develop
task test

# in the main checkout
git switch develop
git merge --ff-only origin/develop
git merge --ff-only <topic>
git push origin develop
```

Do not squash commits whose subjects differ in kind: a `feat:` folded into a `fix:` commit loses its version bump.

Then remove the worktree and its branch:

```sh
git worktree remove ../async-<topic>
git branch -d <topic>
```

Pushing to `develop` publishes nothing. Push as often as needed.

## 3. Release through a pull request into main

A release is one pull request from `develop` into `main`, merged with a merge commit. Never tag by hand: the **Release async** workflow (`.github/workflows/release.yml`) creates the tag and the GitHub Release when the pull request merges.

The commits since the last tag choose the version. The largest change wins:

| Commit subject | Bump | From `v0.3.1` | From `v1.2.0` |
| --- | --- | --- | --- |
| `feat!: …`, `fix(scope)!: …`, or a `BREAKING CHANGE:` footer | minor before v1.0.0, major after | `v0.4.0` | `v2.0.0` |
| `feat: …` or `feat(scope): …` | minor | `v0.4.0` | `v1.3.0` |
| Anything else (`fix:`, `test:`, `docs:`, `build:`, `ci:`, `chore:`) | patch | `v0.3.2` | `v1.2.1` |

While the major number is 0 a breaking change bumps the minor number, so no release is v1.0.0 by accident. v1.0.0 is cut when the owner declares the API stable, by a commit whose message ends with the footer `Release-As: 1.0.0` (its last paragraph); the next release is then v1.0.0 whatever the other commits are. The footer is refused after v1.0.0 and with any other version.

Steps:

1. Run `task version` on `develop`. It prints the current version, the number of pending commits and the version a release would publish. It fails when the `stable` lines of `api/async.txt` changed since the last tag and no commit is marked breaking. If that is not the version you intend, fix the commit subjects before going on.
2. Run `task test` on the exact commit you are about to release.
3. Open the pull request. Its description says what changes, what hosts such as Saba must check before they bump their pin, and the test result.

   ```sh
   gh pr create --base main --head develop --title "Release vX.Y.Z: <summary>"
   ```

4. Merge it with a merge commit. A squash or a rebase discards the subjects that choose the version.

   ```sh
   gh pr merge <number> --merge
   ```

5. Confirm the publication.

   ```sh
   gh run list --limit 1        # Release async, completed successfully
   gh release list --limit 1    # async vX.Y.Z, Latest
   git fetch origin --tags
   ```

6. Bring the merge commit back into `develop`. The tag sits on that commit, and `task version` only sees tags that `develop` contains; without this step it keeps reporting the previous version.

   ```sh
   git switch develop
   git merge --ff-only origin/main
   git push origin develop
   ```

If publication fails, rerun **Release async** in GitHub Actions: a tag that exists without its Release gets one. A later merge also releases every commit that an earlier failed run left unpublished. A push to `main` that is not a merge commit from `develop` fails the run and publishes nothing.

Merging into `main` publishes a version that consumers pin through KRS. Do it only when a release was asked for.
