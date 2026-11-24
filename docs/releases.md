# Releasing async

Use `develop` for daily commits and feature pull requests. Push to `develop` as often as needed.

To release, open one pull request from this repository's `develop` into `main` and merge it with **Create a merge commit**, which keeps the commit messages that choose the version. The merge publishes one Git tag named `vMAJOR.MINOR.PATCH` and one GitHub Release at the merged commit. Consumers pin that tag in KRS.

The commits of the pull request determine the bump. The largest change wins:

| Commit subject | Example starting at `v0.2.0` |
| --- | --- |
| `feat: add connect deadlines` or `feat(connection): add deadlines` | `v0.3.0` |
| `feat!: change the connect API`, `fix(connection)!: change close results` or a `BREAKING CHANGE:` footer | `v1.0.0` |
| Any other subject, including `fix:`, `docs:` and `test:` | `v0.2.1` |

Run `task version` on `develop` to see the version that a release would publish.

If publication fails, rerun **Release async** in GitHub Actions. A later merge also releases every commit that an earlier failed run left unpublished.
