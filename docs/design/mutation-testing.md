# Mutation testing

`make mutation` checks that the tests of the code that decides "refuse, ask or
let through" fail when that code is broken. It copies the tree to a scratch
folder, breaks the code one small way at a time (a mutant), runs the tests of
the code's family, and lists every mutant that no test failed (a survivor). A
survivor fails the run.

## What it covers

The files in `test/mutation/targets.txt`, one line per family:

| Family | Code | Tests that must kill its mutants |
|---|---|---|
| guard | the agent guard (`internal/cli/guard*.go`, `personal_guard.go`) | `guard*_test.go`, `personal_guard_test.go` |
| approval | the approval window and its code (`approval*.go`) | `approval*_test.go` |
| risk | the risk tiers and the policy switch | `policy_switch_test.go`, `risk*_test.go`, `cluster_manifest_risk_test.go` |
| sshgate | the SSH gate (`sshgate*.go`) | `sshgate*_test.go` |
| policy | the command policy (`internal/policy/*.go`) | `internal/policy/*_test.go` |

A mutant is tested only by the test files of its own family. A test of another
family that happens to kill it does not count: move the test, or add one to
the family.

## Which mutants

Default: `ER,IF,IT,NR`, about 5,900 mutants.

| Slug | What it does to the code |
|---|---|
| `ER` | replaces a statement with a panic: the tests never reach the statement |
| `IF` | forces an `if` condition to false |
| `IT` | forces an `if` condition to true |
| `NR` | drops a `!` |

Those are the refusal and decision paths. `CR`, `DR`, `BL`, `LOS` and `COS`
add about 17,000 more mutants (most of them `COS`, the comparison operators);
run them on one file when you changed it (`MUTATION_SLUGS=COS make mutation
FILES=internal/cli/guard_path.go`).

The tests run with `go test -vet=off`, so a mutant that only vet dislikes is
not counted as killed. A mutant that does not compile counts as killed.

## Run it

```bash
make mutation                                   # every file in targets.txt (many hours)
make mutation FILES=internal/cli/risk_keys.go   # one file or a few
```

It needs `mewt`, `jq`, `rsync` and `go` on the path. One mutant costs one
test-binary build and one family test run (10 to 40 seconds for `internal/cli`,
about 2 for `internal/policy`), one after the other. Start it alone on a quiet
machine; run two families at once only on a machine with free cores
(`MUTATION_DIR` and `MUTATION_OUT` keep two runs apart).

Output:

| Where | What |
|---|---|
| `dist/mutation-survivors.tsv` | one line per survivor: file, line, slug, status, old text, new text, mutant id |
| `test/mutation/accepted.txt` | survivors that are the same program (equivalent mutants): `PATH:LINE:SLUG`, a tab, the reason |

A `Timeout` counts as a survivor: it says nothing about the tests.

## When a mutant survives

1. Read the mutant: `mewt print mutant --id ID --config PATH` in the scratch
   folder the run printed.
2. If the changed code does something a test could see, write the test in the
   family's test files. A survivor on a refusal path is never listed in
   `accepted.txt`.
3. If the changed code behaves the same (dead assignment, a branch both of whose
   sides give the same result), list it in `accepted.txt` with the reason.

## The tool

mewt 4.0.0 (Trail of Bits, `github.com/trailofbits/mewt`, released
2026-06-18). Use a pinned release at least 14 days old, never `latest`:

```bash
gh release download v4.0.0 -R trailofbits/mewt -p 'mewt-aarch64-apple-darwin.tar.xz'
shasum -a 256 mewt-aarch64-apple-darwin.tar.xz
# e0ee0fb8eadeade3be22c582e1fcc188865e5a26b7889e1ebd9532099a873f6f
tar -xJf mewt-aarch64-apple-darwin.tar.xz   # in a folder of your own, then put mewt on PATH
```

It is a build tool for contributors. It is not part of the komando binary and
the product never runs it.
