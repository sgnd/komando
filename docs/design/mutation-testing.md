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
| guard-1 to guard-22 | the agent guard (`internal/cli/guard*.go`, `personal_guard.go`), in 22 parts of about 90 minutes each; ten big files are split by mutation kind over three lines each (see "Split a big file" below) | `guard*_test.go`, `personal_guard_test.go`, `security_test.go` |
| guard-23 | the secret-file reader (`internal/cli/sensitive.go`), on its own line because its tests are the command-level ones (`agentsafety_test.go`, `credential_*_test.go`, the kubeconfig tests and others) as well as the guard's | the files listed on its line |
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

## Split a big file

A job should end in about 90 minutes (see "A job that runs too long" for the limits above that). A line is estimated
as the sum of its mutants times the measured seconds per kind for `internal/cli`:

| Kind | Seconds per mutant | Why |
|---|---|---|
| `ER` | 13 | most of them fail at the first test that reaches the statement |
| `IF`, `IT` | 29 | a survivor runs the whole family test set (35 to 47 seconds) |
| `NR` | 39 | |

(Measured in run 46515681517; set-up and the baseline test run add about 5 minutes.)
A file that alone is over 90 minutes is on several lines. A line of `targets.txt` may end with a fifth
field, the mutation kinds that line runs (`ER,NR`, `IF`, `IT`); without it the line runs all four. Rules,
checked by `TestMutationCoverage`:

- every kind of a file is on exactly one line (no kind missing, none twice);
- every line of one file has the same test files and package;
- the fifth field names some, not all, of `ER,IF,IT,NR`.

Today `guard.go`, `guard_home.go`, `guard_vars.go`, `guard_shell.go`, `guard_path.go`,
`guard_local_write.go`, `guard_hook.go`, `guard_home_writes.go`, `guard_agents.go` and
`guard_readers.go` are split in three: `ER,NR` on guard-8 to guard-12, `IF` on guard-13 to guard-17,
`IT` on guard-18 to guard-22. To split another file, add it to the `ER,NR`, `IF` and `IT` lines with the
most room. Re-measure with the mewt database of a finished job (`mutants` joined to `outcomes`:
`duration_ms` per file and `mutation_slug`).

mewt skips a less severe mutant on a line where a more severe one survived. Lines of different kinds do not
see each other, so a split file can list more survivors than the same file in one job; each is a real untested mutant.

`MUTATION_PLAN=1 scripts/mutation.sh` prints `FAMILY`, kinds and file of every entry and stops, with
no mewt, jq, go or scratch copy (`TestMutationPlan` runs it).

## Run it

Before a release tag, run the target files the release changed. A security
release may leave some of them for after the tag: the rule is in
[Release a version](../../CONTRIBUTING.md#release-a-version).

```bash
make mutation                                   # every file in targets.txt (a day or more on one machine)
make mutation FILES=internal/cli/risk_keys.go   # one file or a few
make mutation MUTATION_FAMILY=approval          # one line of targets.txt
```

A run with lines of different kinds (several lines, or one file with `FILES=`) makes one mewt run, config and
database for each set of kinds: `mewt-ER_NR.toml`, `mewt-IF.sqlite` and so on. A run with one set (every
CI job) keeps `mewt.toml` and `mewt.sqlite`. `MUTATION_SLUGS` replaces the fifth field of every line.

It needs `mewt`, `jq`, `rsync` and `go` on the path. One mutant costs one
test-binary build and one family test run (10 to 40 seconds for `internal/cli`,
about 2 for `internal/policy`), one after the other. Start it alone on a quiet
machine; run two families at once only on a machine with free cores
(`MUTATION_DIR` and `MUTATION_OUT` keep two runs apart).

Output:

| Where | What |
|---|---|
| `dist/mutation-survivors.tsv` | one line per survivor: file, line, slug, status, old text, new text, mutant id, mewt config (the id belongs to that config's database) |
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
| Report | `scripts/mutation-report.sh`: joins the survivor lists into the artifact `mutation-report`; the job summary shows counts per family (with its state: `finished`, `stopped: D of T mutants done` or `no list`) and per file; red when a job was red, a family was stopped at its time limit (even with 0 survivors) or a family has no list |

The survivor list is a map of the lines no test notices, and the repository is public: the run log and the job summary show counts only (`MUTATION_QUIET=1`), and the full list lives in the artifacts, kept for 14 days.

Dispatch a campaign only after every fix of a survivor on a refusal path is on main, and never while such a survivor is still open, because any signed-in GitHub user can download the artifacts of a public repository for as long as they are kept.

mewt is installed in the job at the pinned version, checked against the sha256
in the workflow. A job should end in about 90 minutes: when a line grows past about 90 estimated minutes, split it (see "Split a big file").

### A job that runs too long

| Limit | Where | What happens |
|---|---|---|
| `limit` input, default 130 minutes (1 to 130) | `MUTATION_LIMIT` of `scripts/mutation.sh`, counted from the start of the first mewt run (set-up and the baseline test run come before it; they and the upload take about 6 to 8 minutes, so a job ends about 12 to 14 minutes inside its 150) | the mewt run is stopped (TERM, then KILL after 30 seconds), the survivor list of the mutants that finished is still written, with a stop marker next to it (`mutation-survivors-FAMILY.stopped`, one line `D of T`, or `unknown` when `sqlite3` is missing); both are uploaded; the log says `family X stopped after N minutes: D of T mutants done` and the script exits 3 |
| `timeout-minutes: 150` of the job | the workflow | the backstop: a job killed here may lose its survivor list and marker. The upload step is `if: always()`; that GitHub runs it after a job timeout is not verified here. The report job shows a family with no list as `no list` and is red |

A stopped family is never a pass. The report job reads the stop marker and shows the row as
`| guard-10 | 0 | stopped: 400 of 900 mutants done |` and fails, so 0 survivors of a family that did not finish
cannot be read as clean. Split its line (see "Split a big file") or, for one run, raise `limit` (at most 130: the job
needs the rest for set-up and for writing the list). On a Mac, `MUTATION_LIMIT=MINUTES make mutation` does the same;
it needs `timeout` (`gtimeout` from `brew install coreutils`).

Exit codes of `scripts/mutation.sh`: 0 every mutant killed or accepted, 1 a mutant survived, 2 bad input or a
missing tool, 3 stopped by the limit, 4 mewt itself failed. Through `make mutation` (what the workflow runs) make
turns every non-zero code into its own exit code 2 and names the real one in its log line (`Error 3`), so read the
log line or the stop marker, not the exit code of make. The job is red in every non-zero case.

On a Mac run one family at a time to see a result turn red or green (for
example after you added the test for a survivor).

## When a mutant survives

1. Read the mutant: `mewt print mutant --id ID --config PATH`. `PATH` is
   the config the survivor's line names: it lies next to the survivor list
   (`dist/`), with its database, or in `MUTATION_DIR` when you set that. The
   scratch copy a run makes itself is removed when the run ends.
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
