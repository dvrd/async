# Releasing async

Use `develop` for daily commits and feature pull requests. Push to `develop` as often as needed.

To release, open one pull request from this repository's `develop` into `main` and merge it with **Create a merge commit**, which keeps the commit messages that choose the version. The merge publishes one Git tag named `vMAJOR.MINOR.PATCH` and one GitHub Release at the merged commit. Consumers pin that tag in KRS.

The commits of the pull request determine the bump. The largest change wins:

| Commit subject | From `v0.3.1` | From `v1.2.0` |
| --- | --- | --- |
| `feat: add connect deadlines` or `feat(connection): add deadlines` | `v0.4.0` | `v1.3.0` |
| `feat!: change the connect API`, `fix(connection)!: change close results` or a `BREAKING CHANGE:` footer | `v0.4.0` | `v2.0.0` |
| Any other subject, including `fix:`, `docs:` and `test:` | `v0.3.2` | `v1.2.1` |

A commit that `git revert` undid in the same release counts for neither. A footer (`BREAKING CHANGE:`, `Release-As:`) counts only in a message's last paragraph.

While the major number is 0, a breaking change bumps the minor number. v1.0.0 is cut when the owner declares the API stable, by a commit whose message ends with the footer `Release-As: 1.0.0` (its last paragraph); the next release is then v1.0.0 whatever the other commits are. The footer is refused after v1.0.0 and with any other version.

Run `task version` on `develop` to see the version that a release would publish. It also compares the `stable` lines of `api/async.txt` with the previous release: a release that removes or changes one fails unless one of its commits is marked breaking. The workflow runs the same tool, so a release it would refuse is refused before the merge.

If publication fails, rerun **Release async** in GitHub Actions: a tag that exists without its Release gets one. A later merge also releases every commit that an earlier failed run left unpublished. A push to `main` that is not a merge commit from `develop` fails the run and publishes nothing.

## Compatibility

Before v1.0.0 any release may break: every break is listed in [migration.md](migration.md) with what a host must check before it bumps its pin, and nothing is kept under its old name.

From v1.0.0:

- A breaking change ships only in a major release (`feat!:`, `fix!:` or a `BREAKING CHANGE:` footer).
- `feat:` adds names, fields and behaviour without breaking a program that compiled and ran before.
- `fix:` changes behaviour only to match what the documentation already says.
- `api/async.txt` is the review gate, in two tiers that `api/stable-names.txt` chooses. A pull request that removes or changes a `stable` line, or takes a name out of the stable tier, is a major; one that only adds `stable` lines is at most a minor. `internal` lines carry no promise: they may change in a minor release, and migration.md still lists each change. A new root name is internal until it is added to `api/stable-names.txt`. Nothing is made private to avoid that (`docs/architecture.md`, "API rules").
