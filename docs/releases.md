# Releasing async

Each release is an annotated Git tag named `vMAJOR.MINOR.PATCH` on `main`. Consumers pin that tag in KRS.

Run `task version` to see the current version and the one the pending commits produce. Run `task release` to publish it: the task checks that `main` is clean and has unreleased commits, runs `task check`, then creates the tag. Push the tag when the repository has a remote.

The commits since the last tag determine the bump. The largest change wins:

| Commit subject | Example starting at `v0.2.0` |
| --- | --- |
| `feat: add connect deadlines` or `feat(connection): add deadlines` | `v0.3.0` |
| `feat!: change the connect API`, `fix(connection)!: change close results` or a `BREAKING CHANGE:` footer | `v1.0.0` |
| Any other subject, including `fix:`, `docs:` and `test:` | `v0.2.1` |

To choose the bump yourself, run `task release -- --bump major`, `minor` or `patch`.
