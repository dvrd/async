# Releasing async

Use `develop` for daily commits and feature pull requests. Push to `develop` as often as needed.

To release, open one pull request from this repository's `develop` into `main` and merge it with **Create a merge commit**, which keeps the commit messages that choose the version. The merge publishes one Git tag named `vMAJOR.MINOR.PATCH` and one GitHub Release at the merged commit. Consumers pin that tag in KRS.

The commits of the pull request determine the bump. The largest change wins:

| Commit subject | From `v0.3.1` | From `v1.2.0` |
| --- | --- | --- |
| `feat: add connect deadlines` or `feat(connection): add deadlines` | `v0.4.0` | `v1.3.0` |
| `feat!: change the connect API`, `fix(connection)!: change close results` or a `BREAKING CHANGE:` footer | `v0.4.0` | `v2.0.0` |
| Any other subject, including `fix:`, `docs:` and `test:` | `v0.3.2` | `v1.2.1` |

A commit that `git revert` undid in the same release counts for neither. A footer (`BREAKING CHANGE:`, `Release-As:`) counts only in a message's last paragraph. A `BREAKING CHANGE:` line anywhere else (in the subject paragraph, or followed by another paragraph such as a trailer block) fails `task version` and the release, so a break is never released as a patch: move it into the last paragraph or reword it. A commit that counts as breaking already, by the `!` in its subject, passes.

While the major number is 0, a breaking change bumps the minor number. v1.0.0 is cut when the owner declares the API stable, by a commit whose message ends with the footer `Release-As: 1.0.0` (its last paragraph); the next release is then v1.0.0 whatever the other commits are. The footer is refused after v1.0.0 and with any other version.

Run `task version` on `develop` to see the version that a release would publish. It also compares the `stable` lines of `api/async.txt` with the previous release: a release that removes or changes one fails unless one of its commits is marked breaking. The workflow runs the same tool, so a release it would refuse is refused before the merge.

If publication fails, rerun **Release async** in GitHub Actions: a tag that exists without its Release gets one. A later merge also releases every commit that an earlier failed run left unpublished. A push to `main` that is not a merge commit from `develop` fails the run and publishes nothing.

## Compatibility

Before v1.0.0 any release may break: every break is listed in [migration.md](migration.md) with what a host must check before it bumps its pin, and nothing is kept under its old name.

From v1.0.0 the promise covers the stable tier only. A program that uses only stable names, as this section allows, compiles and behaves the same after any minor or patch release. `api/async.txt` records every public root name in two tiers, and `api/stable-names.txt` chooses which names are stable. A pull request that removes or changes a `stable` line, or takes a name out of the stable tier, is a major; one that only adds `stable` lines is at most a minor. A new root name is internal until it is added to `api/stable-names.txt`. Nothing is made private to avoid any of this (`docs/architecture.md`, "API rules").

### What is promised

| Surface | Promise |
| --- | --- |
| Stable tier: the `stable` lines of `api/async.txt`, the names in `api/stable-names.txt` (the unified `Server`, `Client`, websocket and `Stream` layer, `Error` and its enums, the runtime basics, the offload, signal, body-coding and certificate helpers) | Changed or removed only in a major release |
| Internal tier: every other root name, the `internal` lines of `api/async.txt` | Public and snapshotted, no promise: may change in any release; each change is listed in migration.md |
| Deep packages (`shared:async/runtime`, `shared:async/tls`, `shared:async/http/v2`, ...) | Public, for the niche case the root does not cover, no promise: may change in any release; each change a host would notice is listed in migration.md. A host that needs many deep names has found a gap in the root: report it |
| Names starting with `_` (struct fields such as `Server._task`) | No promise. They are public because nothing is made private (`docs/architecture.md`, "API rules"), not because they are part of the API |

A stable procedure that takes or returns an internal-tier or deep type keeps that type stable for as long as it appears in the stable signature.

### How each kind of change is classified

| Change to a stable name | Release |
| --- | --- |
| Remove or rename a name, a parameter, a field, an enum member or a union variant | major |
| Change a parameter's or a field's type, a result's type or count, or a parameter's order | major |
| Add a parameter, unless it is trailing and defaulted so every existing call still compiles | major |
| Add a trailing defaulted parameter | minor |
| Add a field to a config or result struct | minor |
| Reorder fields, or change a struct's size or layout | patch (layout is not promised) |
| Add a member to an enum, or a variant to `Error` or another union | minor (see "Exhaustive switches") |
| Add a new name | minor |
| A behaviour change that makes the code match its documentation | patch (`fix:`) |
| A behaviour change the documentation did not allow, a default value changed, or a behaviour turned on by default | see "Defaults" |

### Exhaustive switches

Odin refuses a `switch` over an enum, or a type `switch` over a union, that does not name every member, unless it is written `#partial switch`. Adding a member to a stable enum, or a variant to `Error`, is a minor release: a program that switches over them writes `#partial switch` (or compares with `==`) and handles the rest in a default case. The exception is an enum whose documentation says it is closed (`Resume_Result`, `Protocol`): adding a member to one is a major.

### Struct fields

Write stable structs with named fields (`async.Server_Config{max_connections = 64}`): a positional literal (`Server_Config{a, b}`) breaks when a field is added. A field's zero value keeps its documented meaning; a new field's zero value keeps the previous behaviour. Handle structs (`Server`, `Client`, `Client_Exchange`, `WS_Session`, `Stream`, ...) are opaque: zero them, pass them by pointer, never copy them or read their `_` fields; their size changes in any release.

### Defaults

A default is what a zero config field or an omitted parameter selects. Changing a documented default value, or turning a behaviour on by default, is a minor release when the previous behaviour stays reachable by setting a field, and the release notes and migration.md say which field restores it (the **Hosts check** line). It is a major release when the previous behaviour is no longer reachable, or when the documentation promised the value itself ("always", a fixed number a host can rely on).

### The Odin fork

async builds only with the Odin fork at `github.com/dvrd/Odin` (branch `experimental`), at the commit `ODIN_COMMIT` records. Every release's notes name the fork repository and that commit, and a host builds with that commit.

| Pin change | Release |
| --- | --- |
| Moving `ODIN_COMMIT` when async still builds with the previous commit and no `core:` type in a stable signature changed | patch (`build:`) |
| Moving it so that async needs the newer compiler (hosts must move their compiler too) | minor, and the notes say so |
| A fork change to a `core:` type that a stable signature names (`net.Endpoint`, the `core:net` enums, `mem.Allocator_Error` and `x509.Error` in `Error`) that breaks a host's code | major, even though `api/async.txt` does not change: the snapshot records the type's name, not its definition |
