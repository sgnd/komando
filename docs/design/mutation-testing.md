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
| guard-1 to guard-5 | the agent guard (`internal/cli/guard*.go`, `personal_guard.go`), in five parts so that no CI job runs over 350 minutes | `guard*_test.go`, `personal_guard_test.go` |
| guard-new-1, guard-new-2 | temporary: `guard_shell.go` and `guard_vars.go`, one file per line, because their mutants did not finish inside the job limit with the rest of their old lines | `guard*_test.go`, `personal_guard_test.go`, `security_test.go` (the command-level tests add no covered statement of these two files) |
| guard-6 | the secret-file reader (`internal/cli/sensitive.go`), on its own line because its tests are the command-level ones (`agentsafety_test.go`, `credential_*_test.go`, the kubeconfig tests and others) as well as the guard's | the files listed on its line of `targets.txt` |
| approval-1, approval-2 | the approval window and its code (`approval*.go`), in two parts | `approval*_test.go` |
| risk | the risk tiers and the policy switch | `policy_switch_test.go`, `risk*_test.go`, `cluster_manifest_risk_test.go` |
| sshgate | the SSH gate (`sshgate*.go`) | `sshgate*_test.go` |
| policy | the command policy (`internal/policy/*.go`) | `internal/policy/*_test.go` |
| vault | the credential vault (`internal/vault`) | `internal/vault/*_test.go` |
| sealdb | the sealed database (`internal/sealdb`) | `internal/sealdb/*_test.go` |
| sealfile, sealrow, sealkey | the seal format, one line per package (`internal/sealfile`, `internal/sealrow`, `internal/sealkey`) | the `*_test.go` files of the same package |
| import-trust | the import checks and the sealed, app and VPN import (`import.go`, `import_vet.go`, `import_sealed.go`, `import_apps.go`, `import_vpn.go`) | `import*_test.go` |
| import-formats | the readers of the import file formats (`import_csv.go`, `import_ec2.go`, `import_mobaxterm.go`, `import_putty.go`, `import_securecrt.go`) | `import*_test.go` |
| copy-sync-guard | the copy and sync guard (`copy_sync_guard.go`) | `copy_sync_guard_test.go` |

A file that is built for one system only (`*_windows.go`, `sync_darwin.go`) is on no
line: the ubuntu job never compiles it, so every mutant of it would survive. Such a
file is listed with its reason in `test/mutation/not-mutated.txt` (`PATH|REASON`).
`TestMutationCoverage` (`internal/ci`) fails when a file with a refusal-code name
(`guard*`, `approval*`, `risk*`, `policy*`, `import*`, `sshgate*`, `personal_guard*`,
`copy_sync_guard`, `gate*` in `internal/cli`; every file of `internal/policy`,
`internal/vault`, `internal/sealdb`, `internal/sealfile`, `internal/sealrow`,
`internal/sealkey`) is on no line of `targets.txt` and not in `not-mutated.txt`.

A mutant is tested only by the test files of its own family. A test of another
family that happens to kill it does not count: move the test, or add one to
the family.

## Which mutants

Default: `ER,IF,IT,NR`, about 9,000 mutants (counted from the line numbers; `mewt mutate` then `mewt status` gives the exact figure).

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
make mutation                                   # every file in targets.txt (a day or more on one machine)
make mutation FILES=internal/cli/risk_keys.go   # one file or a few
make mutation MUTATION_FAMILY=approval          # one line of targets.txt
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

A `Timeout` (a mutant that takes over `MUTATION_TIMEOUT` seconds, default 120) counts as a survivor: it says nothing about the tests.

## The campaign in CI

The whole campaign is too long for a laptop (about 9,000 mutants, most of
them 10 to 20 seconds each). The workflow `.github/workflows/mutation.yml` runs
it on GitHub: **Actions, Mutation, Run workflow** (nothing else starts it). It
has no secret, reads the code and never pushes; two campaigns never run at
once.

| Job | What it does |
|---|---|
| Families | reads the family names from `test/mutation/targets.txt` (or the one in the `family` input) |
| Mutants of FAMILY | one job per family, `make mutation` with `MUTATION_FAMILY`; keeps the survivor list and the mewt database as an artifact |
| Report | joins the survivor lists into the artifact `mutation-report`; the job summary shows counts per family and per file; red when a job was red |

The survivor list is a map of the lines no test notices, and the repository is public: the run log and the job summary show counts only (`MUTATION_QUIET=1`), and the full list lives in the artifacts, kept for 14 days.

Dispatch the first campaign only after every open fix of a survivor on a refusal path is on main, and never while such a survivor is still open, because any signed-in GitHub user can download the artifacts of a public repository for as long as they are kept.

mewt is installed in the job at the pinned version, checked against the sha256
in the workflow. A job must end in under 350 minutes (the job limit in the workflow): when a
family of `internal/cli` grows past about 800 mutants, split its line in
`targets.txt`.

On a Mac run one family at a time to see a result turn red or green (for
example after you added the test for a survivor).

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
