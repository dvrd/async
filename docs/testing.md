# Testing async

Run `task check` for every suite. `task test:odin -- --unit` runs only the unit tests, `--e2e` only the integration suites and `--package connection` only one package.

| Location | Contents |
| --- | --- |
| `tests/<source>_test.odin` | Unit tests of `src/<source>.odin` |
| `tests/<package>/<source>_test.odin` | Unit tests of `src/<package>/<source>.odin` |
| `tests/e2e/<suite>/` | Integration suites over the public interface, with real sockets, threads and processes |
| `tests/e2e/testdata/`, `tests/e2e/load107/` | Fixture programs and the load comparison that the harness builds |
| `tools/harness/` | The suite runner and the gate, load and profile controllers |

Each source file has exactly one unit test file and each unit test file names its source; `task check` fails otherwise. Unit tests declare the package they test, so they reach private declarations: the runner compiles them inside a staged copy of `src/`.
