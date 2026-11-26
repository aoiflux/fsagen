# Changelog

## Unreleased

Generator version **10**. Version 10 grows the host to what a memory image of
it needs, and adds the memory image (below). No shipped example's bytes moved
from version 9: `host.json` changed, and the new `playbook-memory-image`
example has goldens of its own. The goldens are re-recorded under
`testdata/golden/v10/` on Windows 11 and on Linux (WSL Ubuntu 24.04); `v9/` is
gone. This release also adds the Recycle Bin index file and secure deletion
(the last section), which move no byte for an input that does not use them.

### The host, grown for memory

- The host runs a Windows build: 26100 unless a `memory:` block names another
  (14393). The boot processes follow the build: Registry only from 17134.
- Every Windows host now also starts the svchost.exe instances hosting the
  DCOM launcher and the RPC endpoint mapper, and each desktop session's font
  driver host and window manager as the session's virtual accounts (UMFD-n,
  DWM-n). A default host has 15 processes running once booted (MemProcFS
  refuses a kernel walk of ten or fewer).
- Each Windows process has threads, each with an id and a start, and each
  user-space one its loaded images (the program, ntdll.dll, its DLLs, one
  size per image wherever it is loaded), an environment and a current
  directory. The defaults are per program; a declared process may set
  `modules`, `threads`, `environment` and `cwd`. `host.json` records them.
- No process or thread id is a multiple of 1024 (the slot each page of the
  kernel's id table keeps for itself), and thread ids never collide with a
  running process's or thread's. A declared `pid` that is one is refused.

### Memory images: the generator

A `memory:` block (manifest or playbook) writes the host's memory image
beside the run's records: `memory.raw`, `memory.dmp` (a full 64-bit crash
dump), `memory.json` (its truth) and `structures.json` (its layout), with
their digests in the run manifest under `outputs.memory`. Keys: `build`
(26100, the default, or 14393), `ram_mib`, `capture` (default the scenario's
last operation) and `containers`.

- **Profiles.** `memory/profile` embeds one profile per build: the kernel
  PDB's identity, its section table, and the size, member offsets and global
  addresses the generator needs (`memory/profile/needs.go`), derived from the
  public PDB. `tools/memprofile`, a module of its own, writes them from the
  PDB (its own reader for the section header stream) and libvapour's table
  of it; its test regenerates both and requires the committed files to
  match. The gate now vets, tidies and tests that module too.
- **Generator.** `memory/winmem` lays out the host at the capture time. The
  kernel is a stub that claims the build (no Microsoft code). It writes
  processes, threads, tokens, sessions, the kernel's process and module
  lists, the object type table, handle tables (csrss.exe holds a handle to
  each later process of its session), the id table, each process's page
  tables, PEB, parameters, environment, loader lists and VADs, and the
  control area and file object behind each image. Placement is drawn from
  the image's own key.
- **Validation.** The memory battery runs on both builds and on a product
  run of the example. libvapour, Volatility 3, MemProcFS and cdb score 1.0
  in every cell, against projection rules with evidence. The new kinds are
  threads, address ranges, environment variables, handles, the loader-list
  comparison, the process cross-view and pool-scanned processes. Open:
  MemProcFS names no image VAD's file on these images (not scored), and cdb
  is scored on `!process 0 0` only.
- **Truth.** `memory.json` gains each process's regions, handles,
  environment, current directory and its object's physical address, and
  each thread's start addresses; its checks gain the regions' order, each
  library's image region, distinct thread ids and handle values.

### The host (generator version 9)

Every run now happens on one modelled host, and the
artefacts that record the same fact take it from that host rather than each
drawing its own. One change moves bytes for an unchanged input, and it is the
reason for the bump: a shortcut's machine id and volume serial are now the
host's NetBIOS name and the host's volume serial for the target's drive. That
changed the shortcuts in two examples, `playbook-malware-lifecycle` and
`playbook-comprehensive-ransomware`, and their ledgers, answer keys and
modelled bodyfiles with them. An event log's computer and the process that
logs each event, and a prefetch file's volumes, come from the host too; no
shipped example relied on their old defaults, so every other golden stayed
byte-identical.

### The host

A manifest or playbook may describe the machine in a `host:` block: its
operating system, name, domain, boot time, accounts, volumes, logon sessions
and processes. Every key is optional, and without the block a run still has a
Windows host whose name, boot time and volume serials come from the seed. The
model is built before anything is written, with the system processes each
operating system starts and those each logon starts (explorer.exe and
userinit for a Windows desktop logon; sshd and the login shell for an ssh
one). It keeps a machine's invariants:
- no cycle of parents;
- no child before its parent or after it exited;
- no process outliving its logon;
- no two running processes, or two live logons, with one id.
A block that breaks one is refused at the key that breaks it.

Artefacts name a process or logon by its id:
- `process:` on a 4688, a prefetch file, a UserAssist entry and an audit
  execve;
- `logon:` on a 4624, a 1102, a login or logout record and an audit auth,
  login or session_start.

fsagen fills in what each records of it. A field the reference decides that is
also given beside it is refused, so nothing in a scenario contradicts the
model.

Every run writes `host.json` beside the output, its digest in the run manifest
as `host_sha256`. It holds the model, and for each artefact that took values
from it:
- the path;
- the SHA-256 of what was written;
- a witness per value: the record, the artefact's own name for the field, and
  the entity and attribute it equals.

The conformance suite's `TestHostCrossArtefact` runs every example and
workshop and reads each witnessed value with a third-party parser:
- Velocidex evtx, go-prefetch and regparser;
- golnk;
- its own utmp and audit.log decoders.

It compares each value to `host.json`, and all of them agree.
`TestHostCrossArtefactNoticesDisagreement` changes one value of `host.json` at
a time and shows the check notices. `TestCheckNoticesEachInvariant` breaks
each invariant of the model in turn and shows `Check` reports it.

Two examples show the host: `playbook-host-session` (a Windows console logon
whose processes appear in Security.evtx, prefetch, UserAssist and a shortcut)
and `playbook-linux-ssh-session` (an ssh session in wtmp and audit.log). Bulk
mode has no host: its files are independent samples.

Version 9's goldens were recorded under `testdata/golden/v9/` on Windows 11
and on Linux (WSL Ubuntu 24.04, go1.27.0): 42 golden subtests, 20 examples ×
2, plus 2 bulk; `testdata/golden/v8/` went with it.

### Memory images: the validation framework

fsagen will write memory images. The checks for them come first, so every
image is measured from its first byte. Nothing a run writes changes: the
generator version and the goldens are untouched.

The framework is a set of new packages:
- **`memory/truth`.** `memory.json`, what an image holds: the kernel's
  build and PDB, its base and page-table root, boot and capture time, the
  containers with their SHA-256, and each process with its threads and loaded
  libraries. `CheckProcesses` holds the invariants no running machine breaks,
  and runs on the truth and on what every reader reports.
- **`memory/listing`.** `structures.json`, the generator's record of its
  address spaces, objects and stored pointers.
- **`memory/memcheck`.** Reads an image against that listing and the truth:
  - page tables: no 512-identical table, targets inside RAM, the kernel's
    self-reference and entry counts, process spaces sharing the kernel half;
  - the shared user data page and the processor start block;
  - objects mapped and not overlapping;
  - every pointer's value and target, and the back links of lists;
  - pool headers;
  - the kernel image's headers, debug record and exports.
- **`memory/project`.** Each reader's projection, as embedded rules with
  their evidence: libvapour, Volatility 3, MemProcFS and cdb.
- **`memory/observe`.** Parsers for each reader's output.
- **`memory/score`.** Scores what a reader shows against its projection, in
  the oracle's categories: entities by key, and fields by value.

`oracle.Category` gains `Finish`, so a scorer outside the oracle can complete
its counts.

The conformance suite proves the framework on the M1 spike's image: 17
processes, in a raw image and a crash dump.
- `TestMemoryStructure`: the image has no structural fault. That is 17 spaces,
  275 objects and 1,038 pointers.
- `TestMemoryBattery`: every reader present scores 1.0 on every category, in
  every container it opens:

  | Reader | Containers | Process fields scored |
  | --- | --- | --- |
  | libvapour | raw image, crash dump | 151 |
  | Volatility 3 | raw image, crash dump | 134 |
  | MemProcFS | raw image, crash dump | 96 |
  | cdb | crash dump | 68 |

  Each cell also scores the 17 processes. libvapour, Volatility 3 and
  MemProcFS also score 30 libraries and 60 library fields.
- `TestMemoryBatteryNoticesAWrongTruth`: six changes to the truth are each
  caught in the category they belong to.
- `TestMemoryBatteryNoticesADamagedImage`: an active-process link moved to skip
  System is caught by the structural check, and libvapour's strict list walk
  refuses the image.

Each check also has unit tests that break each of its rules in turn: 33 for
the structural check, 14 for the invariants, and others for the projection
rules, the parsers and the scorer.

The conformance module now requires libvapour v0.1.2. fsagen's own `go.mod`
is unchanged.

### The Recycle Bin and secure deletion

Two additions for anti-forensics scenarios.

- **`format: recycle_bin`** writes a Recycle Bin index file (`$I`), version 2
  (Windows 10 and 11) or 1 (Vista to 8.1), from a `recycle` block: the
  original path, size and deletion time. A `rename` moves the file itself to
  its `$R` name. The README no longer lists `$Recycle.Bin` as not generated.
  `TestRecycleLayout`, `TestRecycleBlockRules`.
- **`wipe` on `delete`** deletes as SDelete does: one overwrite in place
  (`zeros` or `random`), up to 26 renames to one repeated letter, then the
  delete. The ledger and the answer key's `deleted` fact record the pattern
  and the names; diff-oracle expects the deleted entry under the last of them
  and no content digest. A directory, a link or a hard-linked file is refused.
  `TestWipeRules`, `TestWipeNames`.
- The JSON schemas and the `fsagen features` list gain the new format, the
  `recycle` and `wipe` fields and their definitions.

## v0.4.0 — redirect chains, cookie jars, the change journal and GPT (2026-10-12)

Generator version **8**. This release adds what workshop evidence for
timestomping and malvertising needs:
- Chrome histories with redirect chains, and Chrome cookie jars.
- A stomp that leaves a third clock behind.
- An NTFS change journal.
- Windows' GPT disk layout.
- `fsagen features`, so a script checks for a capability rather than pin a
  version.
- Three workshop playbooks.

Three changes move bytes for an unchanged input, and they are the reason for
the bump:
- Bulk mode's messages no longer name people (see _No one is named_).
- A scheduled `mace` or `timestomp` moves the change time to when it ran (see
  _A stomp moves the change time_). Four examples' ledgers, answer keys, dry
  runs and modelled bodyfiles changed with it.
- An NTFS image keeps a change journal (see _The NTFS change journal_), which
  moves where later clusters land.

The new history fields, the cookie jar, GPT, `fsagen features` and the image
test only add. Before the bump, every v7 golden for an untouched input stayed
byte-identical with them.

### No one is named

Nothing fsagen writes, ships or tests names a person or an organisation any
more. A bulk-mode message went from `alice@example.com` to `bob@example.com`;
it now goes from `sender@example.com` to `recipient@example.com`, which changes
every bulk `.eml` and `.mbox`. Hence generator version 8.

The examples, the acceptance scenario, the tests and the README changed too:
- People are roles: `user1`, `user2`, `employee`, `recruiter`, `insider`,
  `staff1` to `staff3`.
- Organisations are placeholders on reserved domains: Example Corp
  (`corp.example`), Vendor A to D, Talent Agency, Billing Services Co.
- Hostnames lost their company prefix (`WS042`, `WKS-0417`).
- A USB device is `Generic` `Storage Unit`.

Real software stays where an artefact's own path or format names it, for
example `Software\Microsoft\Windows`, `Google/Chrome` and `kernel32.dll`, and
so does the Windows masquerade a PE's version resource imitates.

These inputs changed, so their goldens were re-recorded. The goldens now live
under `testdata/golden/v8/` on Windows 11 and on Linux (WSL Ubuntu 24.04,
go1.27.0). They are 36 golden subtests: 17 examples × 2, plus 2 bulk. The
frozen `testdata/golden/v5/`, `v6/` and `v7/` are gone; the history below
describes them as they were.

### Workshop datasets

`workshops/` holds three playbooks, one per hands-on exercise. Each is built
into an NTFS image:
- `timestomp`: a tool whose `$STANDARD_INFORMATION` creation time is months
  before its `$FILE_NAME` one, and an archive backdated by its modification
  time alone.
- `malvertising`: an ad click redirected twice by servers, the cookies the
  chain set, a tracker's cookie with no visit behind it, and a download with
  its Mark-of-the-Web.
- `registry-persistence`: a Run value, a RunOnce and a service, among ordinary
  entries, with the 7045 and 4688 events that go with them.

`workshops/README.md` gives the command for each, what a learner should find,
and how to check it with The Sleuth Kit, SQLite and Windows' own parsers.
`TestWorkshopTimestomp`, `TestWorkshopMalvertising` and
`TestWorkshopRegistryPersistence` read each image back through libntfs and
SQLite, and check that the finding is there and the decoys are not findings.

### The acceptance scenario is no longer tied to one consumer

`testdata/acceptance/quilldrop-lite.playbook.yaml` is now
`testdata/acceptance/invoice-lure.playbook.yaml`. The scenario and its checks
(CR-1 to CR-11) are unchanged in substance. Its implant, its staging folder
and its named stream got neutral names. The stream's marker keeps its 29 bytes,
so CR-5 still checks the same size. The test-only stream name `quill` is now
`extra`, and the shortcut machine id `DESKTOP-QUILL` is now `DESKTOP-LAB01`.
Two tests were renamed: `TestStreamsNamedAndSpaceNameWithSizes` and
`TestAcceptanceStompCount`.

### Redirect chains in browser history

A history visit can say it was redirected to rather than navigated to:
`redirect: server` (an HTTP 3xx) or `redirect: client` (a meta refresh or a
script), from the visit its `from_visit` names.
- **Chrome** marks a chain's first visit `CHAIN_START`, its last `CHAIN_END`
  and each later hop `SERVER_REDIRECT` (`0x80000000`) or `CLIENT_REDIRECT`
  (`0x40000000`).
- **Firefox** records a server redirect as `visit_type` 6.
- A visit outside any chain is written exactly as before, with both chain bits.
- A redirect with no `from_visit` is refused, and so is a visit redirected
  onward twice.

A Chrome download can give its whole `url_chain`, first URL to last (ending at
its `url`), and its `referrer`, `tab_url` and `tab_referrer_url`. With none of
these it records its own URL, as before.

Tests: `TestRedirectChainTransitions`, `TestDownloadURLChain`,
`TestRedirectsRefused`, `TestHistoryRedirectRules`, `TestAdChainFromScenario`.

### Chrome cookie jars (`format: chrome_cookies`)

A new format builds a Chromium profile's `Cookies` database: the cookie store
at version 24, with Chromium's own twenty columns and unique index.
- Each cookie gives its host, name, value, path, creation, expiry and
  last-access times, `secure`, `httponly` and `samesite`.
- **Values are stored encrypted, as Chrome stores them.** `value` is empty, and
  `encrypted_value` holds seeded bytes shaped as Chrome's `v10` AES-GCM output,
  with no key behind them. `plaintext: true` writes the values in the clear.
- The query Mutant's `browser_cookies` runs reads every cookie back.
- A cookie Chrome could not have stored is refused: no host or name, a URL for
  a host, an expiry before its creation, or a repeat its unique index forbids.

Tests: `TestCookieJarSchema`, `TestCookieJarReadsAsAToolReadsIt`,
`TestCookieJarDeterministic`, `TestCookiesRefused`, `TestCookieBlockRules`,
`TestAdChainFromScenario`.

### Mark-of-the-Web read back from an NTFS image

`TestNTFSImageCarriesMarkOfTheWeb` writes `examples/playbook-windows-ads-motw.yaml`
into an NTFS image and reads the download's streams back through libntfs. It
checks `Zone.Identifier` byte for byte against what Windows writes, and checks
that the other named stream sits beside it. Before this, a Mark-of-the-Web in
an image was covered only by comparing SHA256SUMS with a run in memory. The
README no longer calls `ads` and `motw` Windows-only: an NTFS image takes both.

### A stomp moves the change time

Setting a file's times changes its record, and `SetFileTime` and `utimensat`
leave the change time ("MFT modified" on NTFS) at the moment they ran. In a
playbook, a `mace` or `timestomp` that sets a `$STANDARD_INFORMATION` time
now does the same. Its change time becomes the time it runs, jitter included,
unless it names `ctime`, which models the tools that set all four through
`NtSetInformationFile`.

The stomped times then sit before a change time they cannot explain: the
third clock. Two cases change only the times they name, as before:
- A `timestomp` of `$FILE_NAME` alone, a raw write to the MFT.
- A manifest's `mace`, whose time is one of the times it sets.

Four examples stomp, so their goldens changed in the change time of one
record each: adversary-data-theft, macro-phish, malware-lifecycle and
persistence-artifacts. `fsagen features` lists the behaviour as
`model.stomp_changes_ctime`.

Tests: `TestStompMovesChangeTime`, `TestMaceLeavesUnnamedTimes`,
`TestWorkshopTimestomp`.

### The NTFS change journal

An NTFS image now keeps `$Extend\$UsnJrnl`, as every Windows system volume
does. `--no-usn-journal` leaves it out, as on a volume where it is off or was
deleted, and the run manifest's `usn_journal` says which.
- **Layout.** The journal is made with the volume, in record 27. `$Max` holds
  Windows' limits (32 MiB, growing by 8 MiB) and the journal's ID. `$J` is a
  sparse stream of version 2 records, none crossing a 4 KiB page.
- **Records.** Each operation journals each file it changes as Windows
  journals a handle: a record the first time each reason appears, then one
  that adds `CLOSE`. A delete shows only in that last record.
- **Times.** Every record carries the time the operation ran, never a time
  the scenario sets. A timestomp therefore shows as `BASIC_INFO_CHANGE` at
  the moment it happened.
- **USN.** A file's `$STANDARD_INFORMATION` keeps the USN of its last record.

The settle pass after the last operation is not journaled. The Sleuth Kit's
`usnjls` reads every record of the workshop images. libntfs reads them too,
opened strict.

Because `$J` takes clusters as it grows, later files land elsewhere. In the
NTFS fixture, one freed log file's clusters now hold journal records, so its
residue is partial. `testdata/golden/image/ntfs.txt` was re-recorded. An
empty volume without the journal is still mkntfs's, byte for byte.

Tests: `TestChangeJournal`, `TestChangeJournalPages`, `TestNoChangeJournal`,
`TestNTFSImageChangeJournal`, `TestWorkshopTimestomp`.

### Windows' GPT layout (`--partition gpt`)

`--partition gpt` lays an NTFS image out as Windows Setup lays out a system
disk, so a tool has to find the volume rather than assume sector 2048:
- a protective MBR, then the primary GPT and its backup, with valid CRCs;
- an EFI system partition holding an empty FAT32 volume;
- a Microsoft reserved partition, left unformatted;
- the Windows partition (basic data), which holds the scenario;
- a recovery partition at the end, holding an empty NTFS volume.

The partitions are on MiB boundaries, named as diskpart names them, and their
GUIDs are drawn from the seed. On a disk of 64 GiB or more they take Windows
Setup's sizes. A smaller disk shrinks them, to no less than 33, 1 and 4 MiB.
A disk too small for the layout is refused, and so is GPT around FAT32 or
ext4. The run manifest lists the partitions under `partitions`. libtable, The
Sleuth Kit's `mmls`, `fdisk` and `sgdisk -v` read the table. MBR stays the
default.

Tests: `TestGPT`, `TestNTFSImageGPT`, `TestImageFlagErrors`.

### `fsagen features`

`fsagen features [--json]` lists what the build can do, by names that stay
stable, so a script can check for a feature rather than pin a version.
- The names cover actions, the fields of an action as dotted paths
  (`field:history.visits.redirect`), `format:` values, playbook and manifest
  keys, image and timeline options (`image.partition:gpt`,
  `image.ntfs.usn_journal`) and behaviours (`model.stomp_changes_ctime`).
- They come from the tables the build checks its input against, so the list
  cannot claim what a run would refuse.
- `--json` adds the version and the generator version.
- A listed name stays listed. `testdata/golden/features.txt` records them,
  and a name that goes missing fails the tests as the breaking change it is.

Tests: `TestFeatures`, `TestFeatureFieldsAreAccepted`,
`TestFeaturesKeepEveryName`.

### `examples/scene.yaml` is read as the manifest it is

`scene.yaml` (`3a80b7c`) is a manifest, but the example tests treated only
`manifest-*` files as manifests. Seven tests failed on it, each only on its
`scene` subtest. `exampleMode` now also recognises a top-level `operations:`
key, so the file keeps the name the README's `--manifest scene.yaml` uses. Its
goldens were recorded on Windows and Linux, so the golden subtests are now
36: 17 examples × 2, plus 2 bulk.

### Upgrading

- **A corpus made under v0.3.0 does not reproduce.** Generator version 8
  writes other bytes for bulk messages, stomped files and every NTFS image.
  Regenerate it, or keep v0.3.0 to reproduce it.
- **`--no-usn-journal` gives back an NTFS image without a change journal.**
  It does not give back v0.3.0's bytes, because a stomp now moves the change
  time.
- **`features` is a command now.** In v0.3.0, `fsagen features` wrote a bulk
  corpus into a directory named `features`. To do that now, write
  `fsagen ./features`.
- **Nothing v0.3.0 accepted is refused.** The new keys, the new format and the
  new flags only add. Their own misuse is refused: a redirect with no
  `from_visit`, an impossible cookie, `--partition gpt` with no NTFS volume,
  and a disk too small for it.

### Verified on

Windows 11 (26300) and Ubuntu 24.04/ext4 under WSL2, at the tree committed as
`4a1b864`.

- **Both hosts.** `go test ./...` passed, and so did `go test -race ./...`.
  The goldens ran at 36 subtests and 0 skips for
  `TestExampleContentGoldens|TestDryRunGoldens`, and 2 and 0 for
  `TestBulkGoldens`.
- **Windows.** `go run ./tools/gate` passed: vet, gofmt, tidy, `-race`, the
  conformance module, and all eight cross-compiled targets.
- **Ubuntu.** The Sleuth Kit 4.12.1 read the change journal (`usnjls`), the
  third clock (`istat`) and the GPT image (`mmls`, `fsstat`, `fls`).
  `fdisk` read the partition table, and `sgdisk -v` found no problems.
- **Across hosts.** The three workshop images and a GPT image are
  byte-identical when built on Windows and on Ubuntu.

## v0.3.0 — disk images, and a tool scored against them (2026-10-11)

Generator version **7**. fsagen now writes FAT32, ext4 and NTFS disk images
byte by byte, with the residue a real volume keeps, and `fsagen diff-oracle`
scores a forensic tool's report against what a run made. It also builds the
artefacts an investigator reads first: Windows shortcuts, prefetch files,
event logs and registry hives, Linux login records and audit logs, and
macro-enabled Office documents. Scenarios gain timestomps, hard links,
symlinks and junctions, slack, and ATT&CK tags.

Until _Generator version 7_, nothing below changed a byte an existing input
produces, and every v6 golden for an untouched input stayed byte-identical (the
four examples that gained tags re-recorded only their ledger, answer key and
dry-run listing). That section is the one planned bump; `testdata/golden/v6/`
stays beside `v7/` until the owner retires it. Nothing after it changes a byte
either: `diff-oracle` only reads, the target abstraction is internal, disk
images are a new kind of output, and the last five sections move fsagen onto
the owner's own libraries without changing what it writes. A run into a
directory writes what it wrote under generator version 7.

**Inputs that used to be refused are now accepted.** `.xlsx` was refused as a
format fsagen could not build; it now builds one (see _Macro-enabled Office
documents_).

**Inputs that used to be accepted are now refused.** An extension or a name
that promises a format fsagen now builds means that format, so the same name
given only `content_len` — filler under a name that promises a real artefact,
the silent wrong output this tool exists to prevent — is an error that asks for
the format's block, as `.exe` did when PE inference arrived:

- `.lnk` means `format: lnk`. `playbook-malware-lifecycle` had exactly that: its
  startup-folder `WindowsUpdate.lnk` is now a real shortcut to the dropper the
  scenario plants (941 bytes instead of 256). Its goldens were re-recorded on
  both platforms; one line of its corpus fingerprint moved, the shortcut's, and
  nothing else did. `examples/INVESTIGATION_WORKFLOW.md` shows the new size and
  MD5.
- `.pf` means `format: prefetch` and `.evtx` means `format: evtx`; `.hve` and
  the names `NTUSER.DAT`, `USRCLASS.DAT`, `SYSTEM`, `SOFTWARE`, `SAM`,
  `SECURITY` and `DEFAULT` mean `format: regf`; the names `utmp`, `wtmp` and
  `btmp` mean `format: utmp`, and `audit.log` means `format: auditd`. `.dat`
  alone infers nothing: it names plenty of files that are not hives (an
  example and the acceptance scenario stage `.dat` files).
  `playbook-comprehensive-ransomware` wrote 512 bytes of filler to
  `winevt/Logs/Security.evtx`; it is now the cleared Security log the scenario
  describes, holding the 1102 that says who cleared it (69632 bytes). Its
  goldens were re-recorded on both platforms; the log's line and the input hash
  moved, and nothing else did.

### ATT&CK tags and a Navigator layer (8eacf86)

Any operation, playbook action or playbook step takes `mitre: [T1070.006, ...]`.
An action exhibits its step's techniques and its own. The IDs are checked for
shape only (`T1234` or `T1234.001`); fsagen does not embed the ATT&CK catalogue.
The ledger, the answer key and the dry-run listing carry each operation's
techniques, and a run with at least one tagged operation that ran writes
`mitre-layer.json` — an ATT&CK Navigator layer, format 4.5 — beside the answer
key, its digest recorded in the run manifest. A rerun without tags removes a
stale layer.

Tagging moves no byte. An action without an `id` takes its random key from a hash
of its own YAML; `mitre` is now left out of that hash, so the key is the same
tagged or not (`TestMitreLeavesRandomKeyAlone`, proved load-bearing by emptying
the exclusion; `TestMitreLayerWritten` compares the two corpora).
`playbook-log-tampering`, `-windows-ads-motw`, `-persistence-artifacts` and
`-insider-threat-exfil` are tagged. Their input changed, so their ledger, answer
key and dry-run goldens were re-recorded on Windows and under WSL; every one was
checked to differ only by the `mitre` fields and the `src` line numbers the new
lines shifted.

### Timesketch timelines (8eacf86)

`--timeline-format timesketch` writes the JSON lines Timesketch imports: one
event per entry and known time, as Plaso's file-stat parser emits them, with
`message`, `datetime`, `timestamp_desc` (Plaso's names), `@timestamp`, integer
microseconds and the entry's attributes. Times finer than a microsecond are cut
down to it. It is chosen by name only, since `.jsonl` already means `jsonl`.
The format lists in `--help`, the flag's own help and its two error messages
are now built from the timeline package's format table rather than written out
by hand in four places.

### Windows shortcuts (`.lnk`) (8eacf86)

`format: lnk`, inferred from `.lnk`, with an `lnk:` block, writes a shell link
as [MS-SHLLINK] lays it out: the header with the target's times, size and
attributes; the ID list down to the target, each folder an 8.3 name plus a
`0xBEEF0004` block with the long name; the LinkInfo with drive type, volume
serial, label and path (ANSI and, for a non-ASCII path, Unicode); the strings;
and the TrackerDataBlock with the machine name and the volume and object ids.
Times default to the operation's; serial, machine name and the NTFS file
reference are drawn from the operation's stream when not given.

It is read back three ways. A reader in the tests walks every structure from
the sizes and offsets the link gives. Windows' own shell resolves the target,
strings, icon and window state. And golnk, a third-party Go parser, reads it in
the new **conformance module** (`internal/conformance`), a separate Go module so
that test-only parsers never enter fsagen's `go.mod`; the gate now vets, tidies
and tests it. golnk turned out to read the header's access and write times the
wrong way round; which offset holds which was settled against a shortcut
Windows saves itself (`TestLNKHeaderTimeOrderMatchesWindows`), and fsagen
follows Windows and the specification.

The shared Windows encodings — FILETIME, GUIDs in their on-disk layout,
version 1 GUIDs, UTF-16LE, MS-DOS dates — now live in `libgen/winbin.go`;
`utf16z` and `dosTime` moved there from `pe.go` and `zipgen.go` unchanged.

### Slack canaries (8eacf86)

A `create` or `update` takes `slack: {cluster_size, kind, fragment_of}` and
leaves bytes in the rest of the file's last cluster: a canary (a marker naming
the object, seeded text, the marker again at every sector boundary), the marker
repeated, or the first bytes of another file. The ledger and a new `slack`
answer-key fact record kind, cluster size, offset, length, SHA-256 and whether
the bytes were verified.

Slack is a capability. On live NTFS it is best effort: the file is written long,
flushed and shrunk back with `FlushFileBuffers` around `SetEndOfFile`, and the
record says `verified: false`, because only a raw read of the volume can confirm
it — `TestSlackSurvivesOnRawNTFS` in the conformance suite does that as an
administrator with Velocidex's go-ntfs, following the file's own data runs. A
file of 1 KiB or less (possibly MFT-resident), and a `cluster_size` that is not
the volume's (read with `GetDiskFreeSpaceW`), are refused. Every other live file
system refuses slack at pre-flight: ext4 zeroes a block's tail on truncate, and
tmpfs and btrfs keep none. With `--on-unsupported=skip` the file is written
without its slack and the run manifest records the dropped `slack` field.

**Deviations from the plan.** Slack applies to `create` and `update`, not
`append`: the model does not track a file's size, so where an appended file's
last cluster ends is not known before the run. `fragment_of` names a file that
still exists at that point in the scenario; one already deleted has no bytes
left to copy. A structured format (pe, zip, docx, ...) cannot take slack, as its
size is only known once it is built.

### Prefetch files (e0b4578)

`format: prefetch`, inferred from `.pf`, with a `prefetch:` block, writes the
prefetch file Windows 10 (SCCA version 30, in its 1903 layout) or Windows 11
(version 31) keeps for a program: its name and path hash, run count, last eight
run times, the files it loaded and the volumes they were on, each volume named
`\VOLUME{<created>-<serial>}` as Windows names it. ntdll.dll and the program
are always listed. The hash is checked against two real Windows 10 prefetch
file names, and a file named `NAME.EXE-XXXXXXXX.pf` must match its program, or
the scenario is refused.

It is compressed as Windows compresses it: a `MAM` header and [MS-XCA]
LZ77+Huffman (XPRESS Huffman), by a new deterministic encoder in
`libgen/xpress.go` with length-limited canonical codes by package-merge.
Windows' own `RtlDecompressBufferEx` decodes everything the encoder writes, as
do a decoder written from the specification and go-prefetch's. The run count is
written where Windows 10 1903 and later keep it, and the field older files kept
it in is zero, so every parser reads one count: go-prefetch reads the older
field first, PECmd the newer when the field between them is set, which it is.

### Event logs (`.evtx`) (e0b4578)

`format: evtx`, inferred from `.evtx`, with an `evtx:` block, writes a Windows
event log: the file header, 64 KiB chunks with their 64-bucket string and
32-bucket template tables, and each event as binary XML, its template defined
inline the first time a chunk uses it, names interned per chunk with Windows'
name hash, records padded to eight bytes, every CRC right. Events 4624, 4688,
7045 and 1102 are built in with Windows' own provider, channel, version, task,
keywords and data names and types (1102 as `UserData`); any other event names
its provider. Windows' own `Get-WinEvent -Path` renders every record to exactly
the XML the events describe, across several chunks, and Velocidex's evtx reads
every value back. Where Windows nests event data in a template of its own,
fsagen uses one template per event.

A `data:` map is a new kind of field for the template pass: its values are
rendered in key order, so random draws stay reproducible, and its keys stay
literal. Each repetition of a playbook action renders into a map of its own
(`TestEvtxRepeatedRendersEachTime`, proved load-bearing by removing the copy).

### Registry hives (e0b4578)

`format: regf`, inferred from a hive's name or `.hve`, with a `registry:` block,
writes a version 1.5 hive: keys with their last-write times, values of the eight
common types (inline, in a cell, or in big-data segments), hash leaves sorted
the way Windows looks names up and an index of leaves past 512 subkeys, names a
byte per character when they fit (as Windows stores them), one shared security
descriptor, and a checksummed base block. `run`, `userassist` and `usbstor`
write those artefacts where their hive keeps them: the Run key; Explorer's
ROT13'd, known-folder-GUID UserAssist records with their 72-byte values; and a
USB stick's `Enum\USBSTOR` key with its install, arrival and removal times as
FILETIME device properties, plus the `Select` key. An artefact in the wrong hive
is refused.

Windows' own registry loads every hive the tests build, as an application hive
(`RegLoadAppKey`, which needs no administrator), and reads each key, value,
type and time back. It found one thing the format documentation does not say:
Windows drops a big value whose last segment cell holds less than a full 16344
bytes, so every segment is now written full, the last one padded. Velocidex's
regparser reads the hives too.

### Linux login records and audit logs (e0b4578)

`format: utmp`, inferred from the names `utmp`, `wtmp` and `btmp`, writes
glibc's 384-byte `struct utmp`: boots, shutdowns, logins, logouts (taking their
login's line, id and pid) and, in btmp only, failed logins. A time after
2038-01-19T03:14:07Z does not fit its 32-bit seconds and is refused.
util-linux's `utmpdump` and `last` read the records back, `last` pairing each
login with its logout (run under WSL; skipped where they are not installed).

`format: auditd`, inferred from `audit.log`, writes auditd's raw log: an
`execve` as the kernel records it (`SYSCALL`, `EXECVE`, `CWD`, two `PATH`s,
`PROCTITLE`, one serial), and `USER_AUTH`, `USER_LOGIN` and `USER_START` as PAM
and sshd write them, with strings hex-encoded by the kernel's own rule. Serials
start from the seed and rise. `TestAuditLogReadByAusearch` runs `ausearch`
where it is installed; it was not on any machine this was tested on, so nothing
outside fsagen has read these logs yet.

In a playbook, a login record or audit event that names no user is the actor's.

### Conformance module (e0b4578)

go-prefetch, evtx and regparser, all Velocidex's and Apache-2.0, join golnk and
go-ntfs in `internal/conformance`. Each was checked to be pure Go and to build
on the pinned toolchain before it was added.

**Deviations from the plan.** `.dat` is not inferred as a hive (see above). A
built-in event's data names are checked, but a name left out takes the value
Windows writes when it has none rather than being an error: requiring all 27 of
a 4624's would make the block unusable. EVTX writes one template per event
rather than Windows' nested event-data template. The prefetch block has no
`device_path`: a volume's name follows from its serial and creation time, and
the hash's volume number is `harddisk_volume`.

### Timestomp (46206db)

A new action, `timestomp`, sets times the way anti-forensic tools do: its
`atime`, `mtime`, `ctime` and `crtime` are the `$STANDARD_INFORMATION` times,
set as `mace` sets them, and `fn_atime`, `fn_mtime`, `fn_ctime` and `fn_crtime`
are the `$FILE_NAME` times beside them. The model now carries `$FILE_NAME`
times for every object, following NTFS: all four at the time the object is
born, copied from its own times when it is renamed (which is how the
double-rename trick makes the two sets agree), and moved otherwise only by a
`timestomp`.

No live volume lets a program set a `$FILE_NAME` time, so the new capability
`FilenameTimes` is false on every one (the run manifest's
`filename_times_controlled` now reports it rather than a constant). An `fn_`
time is a pre-flight error there, or with `--on-unsupported=skip` is dropped
and recorded while the rest of the stomp runs.

The `stomped` fact of a `timestomp` adds `fn_times`, `fn_controlled` (false on
a live volume: the times are what the scenario means, not what is on disk),
`delta` (each `$STANDARD_INFORMATION` time minus its `$FILE_NAME` time, in
seconds, as an exact decimal) and `timestomp_detected` (the creation times
compared as MFTECmd's `SI<FN` column compares them). Its ledger entry and
`--dry-run` line carry `fn_times`. A `mace`'s fact, entry and line are
unchanged.

**Deviations from the plan.** The fact keeps `times` for the
`$STANDARD_INFORMATION` times, as `mace`'s does, rather than a new `si_times`.
Modelled timelines do not yet write `($FILE_NAME)` lines: they would only
appear where those times are controlled, which no live run is, and the csv
timeline would need a column for them. They come with the NTFS image target.

### Macro-enabled Office documents (46206db)

`format: docm`, `xlsx` and `xlsm`, inferred from their extensions, write a Word
document with a VBA project, an Excel workbook (one sheet, its column A
holding the text a line to a row, at most 32767 characters a cell), and the
same workbook with a VBA project. `.xlsx` is no longer refused. The `docx`
block now also applies to `docm`, and a new `xlsx` block carries the same
properties for workbooks.

The project holds one macro, and it is inert: it assigns a marker string to a
local variable and does nothing else, and the new `vba` block can only choose
its entry point (`AutoOpen` or `Document_Open`; `Auto_Open` or
`Workbook_Open`), the standard module it sits in, and the marker, printable
ASCII without a double quote. It is written from [MS-OVBA] on a new
compound-file writer (`libgen/cfb.go`, [MS-CFB] version 3, every time zero,
an all-black tree) and a compressor that reproduces the specification's three
worked examples byte for byte. There is no p-code; Office compiles the source.

Read back by Windows' own structured storage (`StgOpenStorageEx`, in every
run of the suite on Windows), by mscfb in the conformance module, by Word and
Excel (opt-in, `FSAGEN_OFFICE=1`: both open every kind with macros forcibly
disabled and find the project; Word compiles the source and saves it back
unchanged), and by olevba where it is installed (it extracts each macro and
reports only its entry point; on Excel projects it also reports the class
GUIDs every Excel project carries as hex strings, as it does for a workbook
Excel wrote).

**Deviations from the plan.** Spreadsheets get an `xlsx` block of their own
rather than sharing `docx`. The PROJECT stream's encrypted fields, the module
list and the dir stream were checked against a project Excel wrote
(XlsxWriter's sample), which is how the project-key rule (the byte sum of the
project's ID, braces included) was confirmed before Word confirmed the whole.

### Hard links, symlinks and junctions (46206db)

Three new actions make links, and fsagen never follows one. `hardlink` gives a
file a second name; `symlink` writes a target relative to the link's directory
(dangling allowed; outside the output only with `allow_external_target`), its
`target_type` deciding on Windows whether it is a directory link;
`junction` (Windows) points at a directory in the output.

The model gained a layer of names: an object has one or more, each with its
own `$FILE_NAME` times, ids tag names rather than objects, and deleting a name
the file is not left without only unlinks it. Nothing is written, read,
copied or streamed through a link, and every walk of the output stops at one:
SHA256SUMS lists a hard-linked file under each name and counts links in
`outputs.links` instead of reading them; the observed timeline types a
junction as a link from its reparse tag rather than as an irregular file; the
golden fingerprint writes `l <target> <path>`; `--into-existing` seeds links
and hard-linked names as such. On Unix times are now set with
`AT_SYMLINK_NOFOLLOW` (`os.Root.Chtimes` followed a final symlink), so a
link's times are its own.

On Windows the symlink and junction reparse points are written by fsagen,
relative to their parent opened through the root, laid out as
`CreateSymbolicLinkW` and `mklink /J` lay them out; the junction's data
matches `mklink /J`'s byte for byte. Symlinks need Developer Mode or the
privilege, which is tried once in a temporary directory. Loops of every kind
are written and every walk ends. All of it runs on Windows 11 and on Linux
(ext4).

The ledger's `kind` adds `symlink` and `junction`, with `target`, and `links`
counts a hard-linked file's names; the answer key adds `linked`, `unlinked`,
and `created` with a link's `target`; timelines name a link `path -> target`
and give `links` and `link_target` in JSON lines.

**Deviations from the plan.** A link the platform cannot make is a pre-flight
error even with `--on-unsupported=skip`: later actions and the settle pass
would act on a name that is not there. A junction's target is a path in the
output, written as `path` is, while a symlink's is relative to the link, as
the file system stores it. Directory descent is not guarded by a set of
visited file IDs: no walk descends through a link in the first place, which
the loop test proves.

### Generator version 7 (46206db)

`constant.GeneratorVersion` is **7**, the single bump this release planned. It
bundles three changes to covered output:

- **Bulk mode gains the forensic artefacts**: a shortcut, a prefetch file named
  for its program and path hash, an event log, `NTUSER.DAT` (in a profile
  directory), `wtmp` and `audit.log` (in a host directory), and a `.docm` and
  `.xlsm` with an inert macro, each from the builder its format uses
  (`TestBulkForensicKindsParse`). Files are still rendered in parallel but are
  now written in the plan's order, so a target that places every byte itself
  gets the same order every run.
- **The answer key gives each `created` and `modified` fact its `md5`**, as
  timelines and most tools report it beside the SHA-256.
- **The run manifest records more of what the target can do**: `slack` and
  `cluster_size`, `hardlinks`, `symlinks` and `junctions`, and
  `filename_times_controlled` from the target rather than as a constant.

A new example, `playbook-macro-phish`, puts a `.docm`, a `timestomp`, a
`hardlink` and an `.xlsx` through every golden and the determinism harness;
it uses no feature a platform lacks, so it runs everywhere. Its
`mtime_before_crtime` fact names the payload by its first name, not the hard
link that sorts before it.

The goldens were recorded under `testdata/golden/v7/` on Windows 11 and under
WSL Ubuntu, and each platform then reproduced them without `-update`. Against
v6, on both platforms, every example's corpus fingerprint, ledger, modelled
bodyfile and dry-run listing is byte-identical; every answer key differs only
by the new `md5` fields; and the two bulk corpora differ only by the files of
the new kinds, every existing bulk file keeping its name and bytes.

### Scoring a tool: `fsagen diff-oracle` (238dd95)

fsagen's first subcommand scores what a forensic tool reports about a
generated tree against what the run made, in six categories: the names
present, the deleted entries, the named streams, the times of everything
found, the digests the tool computed, and links. Each gets true and false
positives and negatives, precision, recall and F1, with the tool's line numbers
for everything missed, made up or wrong; `--scorecard` writes the lot as JSON
and `--fail-under` turns the overall F1 into an exit status (3). It reads The
Sleuth Kit's bodyfile (`fls -m`), Plaso's l2tcsv, dynamic CSV and JSON lines,
and fsagen's own timelines, detecting which from the first line, and finds the
output root inside the tool's paths itself. `run` dispatches to it when the
first argument is `diff-oracle`, so a directory of that name is written
`./diff-oracle` (`TestDiffOracleDispatch`). New package `oracle/`; no new
dependency.

Deviations from the plan:

- **The expected state is folded from the ledger, not the answer key.** The
  answer key is derived from the ledger and leaves out what scoring needs most:
  the times of every object, directories and the deleted. `SHA256SUMS`,
  written beside it, covers the files no operation made, so the oracle also
  scores `--into-existing` runs and bulk corpora (names and digests).
- **Directory times need `--model`.** Every entry added to a directory moves its
  times at the operation's clock, which the ledger does not record (a playbook's
  jitter, a manifest's explicit times); so does a file's change time after a
  `rotate` or the loss of one of its hard links. Those are left unscored
  rather than guessed, unless a modelled timeline of the run supplies them. The
  plan had `--model` supply inodes; inodes are instead checked for consistency
  (a hard-linked file's names share one), which needs no model.
- **NTFS `$FILE_NAME` records, residue and slack are not scored yet.** They are
  recognised and set aside; the image targets, where fsagen controls them,
  will score them.
- **Plaso was not run.** WSL has neither Python's headers nor a password-free
  sudo to build it. The readers follow Plaso's output modules as its source
  writes them (17 unquoted l2tcsv fields with commas written as spaces, MACB
  grouping per instant, `TYPE:` display-name prefixes, the `fs:stat` formatter's
  message), and the fixtures were written to that shape from the macro-phish
  example's model.

Checked by `TestModelledBodyfilesScoreOne`: every example's modelled bodyfile,
on both platforms, scores 1 in every category against its ledger with no
tolerance, which is the proof that the ledger fold reproduces the model,
deleted generations, hard links, streams and stomped times included. A real
run's modelled timeline also scores 1 with directory times
(`TestDiffOracleScoresFsagenTimelines`), and so does its observed timeline read
back from this NTFS volume, on everything a live volume keeps.

The README's quick start said fifteen worked examples; there are sixteen since
`playbook-macro-phish`.

### Targets: one interface for a live directory and an image (5d1ba05)

Everything a run writes and reads back now goes through the new leaf package
`target/`, so the file-system images to come can take a scenario without the
executor knowing which it has. It holds the shared types (`Times`,
`Granularity`, `Meta`, `Stream`, `Caps`, `SlackSupport`, `File`), the
`Reader`, `Writer` and `Target` interfaces, and three optional ones a target
implements when its capabilities say so: `Linker`, `Slacker`, and `Finisher`,
for a target built in one go whose output is final only once `Finish` has run.
No output changed: every golden, on both platforms, is byte-identical.

- `sandbox.FS` is the live target. Its types are aliases of `target`'s, and the
  capability set moved from `manifest.Caps` to `FS.Caps`; `compile.Caps` and
  `compile.SlackSupport` are aliases too.
- `manifest.ExecContext.FS` is a `target.Target`, with a `Read` reader that
  verifying reads back through. `manifest.Run` executes a compiled program on
  any target; `manifest.Finish` settles and verifies, and for a `Finisher`
  settles, finishes, and then verifies through the finished reader. The CLI's
  generating pass keeps its live order (digest, then settle, which puts back
  any access time the digests moved) and takes the other for a `Finisher`
  (settle, finish, verify, then digest what was finished).
- `runinfo.WriteSums`, `libgen.Generate`, `timeline.GenerateFrom` (new; a
  timeline of any `target.Reader`) and `--into-existing`'s model seeding take
  the interfaces. `SHA256SUMS` is now read through the quiet handles every
  other read uses; its bytes are the same.
- `internal/memtarget` is a target in memory, and a `Finisher`.
  `TestOneGoTargetReproducesWindowsGoldens` runs every example through the
  CLI's generating pass into it with the capabilities of a Windows NTFS volume:
  the corpus, ledger, answer key and `SHA256SUMS` are the Windows goldens', on
  any platform, with `Finish` called once and nothing written after it
  (truncating its streams, or dropping change times from its reads, fails the
  test). `TestOneGoTargetTakesBulk` does the same for the bulk golden.

Deviations from the plan:

- **The residue and slack records, `$FILE_NAME` times and the image clock wait
  for the first image.** The plan had their types (`Forensic`,
  `FilenameTimer`, `OpObserver`) land here; nothing would use them yet, and
  the first driver that produces them should set their shape.
- **`--validate` and `--dry-run` still take the host's capabilities;** they take
  an image driver's with `--image`, which arrives with the first image.
- **An observed timeline still reports permission bits the host's way**
  (`sandbox.ModeHasPermissions`); a target-owned answer comes with the first
  image reader, which is when an observed timeline of an image is allowed.

`TestCFBReadByWindows` failed now and then with a nil COM interface: the address
of a local passed through the test's `comCall` helper as a `uintptr` could go
stale when the stack grew before the call. The helper is now marked
`//go:uintptrescapes`, as `syscall.SyscallN` and x/sys's `LazyProc.Call` are.

### FAT32 disk images (4614958)

`--image FILE --image-fs fat32 --image-size SIZE` writes a scenario into a disk
image that fsagen builds byte by byte, in place of an output directory (see
_Disk images_ in the README). The same seed and input make the same image on
every platform.

**The image.**
- **Containers** (`volume/container`): a raw disk (`.raw`, `.dd`, `.img`) or
  a fixed VHD (`.vhd`). The file system is bare (`--partition none`) or in
  one MBR partition 1 MiB in (`--partition mbr`, the default). The disk
  signature, VHD ID and volume serial are drawn from the seed, on a key no
  content draws from.
- **FAT32** (`volume/fat`), laid out as Windows formats and writes it:
  - Windows' cluster sizes, and Microsoft's formula for the FAT size. Fewer
    than 65,525 clusters is refused, with the smallest size that would do.
  - Long names, with the short names Windows generates, the `~5`-on checksum
    form included. It was checked against names Windows 11 made itself,
    since the checksum ReactOS publishes does not match them.
  - NTRes case bits for 8.3 names whose parts are each one case.
  - Times in UTC, to FAT's resolution.
  - Deleted entries reused first; `0xE5` deletes that leave the entry and
    the clusters.
  - Renames that leave their old entries; truncated rewrites that leave
    their old clusters.
  - Next-fit allocation, as Windows does, or `--alloc first-fit`.
- **Writing and failure.** The image is written to a temporary file and named
  only once the run succeeds. A failed run leaves nothing but its records,
  and an image already there is replaced only with `--clean`.
- **Checking first.** `--validate` and `--dry-run` with `--image` check the
  scenario against the image's file system, not the host's.

**What is refused.** Pre-flight now also refuses:
- a time outside what the volume can store: `Caps.MinTime` and `MaxTime`, so
  for FAT nothing before 1980 or after 2107;
- a name the volume cannot hold: `Caps.ValidName`, for FAT the characters
  Windows forbids;
- two names that differ only in case, on a volume that cannot tell them
  apart (`Caps.FoldsCase`), even with `--allow-nonportable`.

On every target, a slack block's `cluster_size` must now be the volume's
whenever the volume's is known. Before, that applied to live NTFS only.

**What the run records.**
- **Run manifest.** It gains `"target": "image"`, an `image` block, `image_sha256`
  under `outputs`, and `capabilities.time_resolution`: how finely the volume
  keeps each time. All of these are left out for a run into a directory.
- **Answer key.** It gains `residue` facts: the deleted entry each delete or
  rename left, by its Sleuth Kit address and image offset, and whether a
  later name reused it; the extents and digest of what a delete or overwrite
  freed; and whether that content is still `full`y, `partial`ly or not at
  all recoverable, with the ranges overwritten.
- **Slack.** Slack on an image is written into the cluster and recorded
  `verified: true`.

**diff-oracle on image runs.**
- It allows for the volume's resolution: FAT keeps the access date only, so a
  report of midnight matches.
- It matches a deleted entry by the address the answer key gives it. FAT
  loses a deleted name's first character, which is how The Sleuth Kit shows
  it.
- It does not expect an entry a later write reused.

TSK's bodyfile of the fixture image scores 1.0 for files, deleted entries and
times.

**Core.** `volume.Volume` is the target an image is written through. It keeps
the tree as the scenario sees it and hands each change to a `volume.Driver`,
which writes content and directories through to the image as they change and
the FATs and boot sectors when finished. Once finished, the driver reads the
image back with its own parser. That parser is what the run verifies and
digests, and what an observed timeline of an image reads (`--timeline` works
with `--image`). Residue is recorded as it is left (`volume.Tracker`), and
whether it survived is worked out once the image is finished.

**Interfaces.** `target` gains:
- `OpObserver`, whose `BeginOp(n)` the executor calls before each operation,
  so residue names the ledger entry that left it;
- `Forensic`, for a target that reports `Residue()`;
- the `Residue`, `ResidueEntry` and `Extent` records.

**Tests.**
- **Every example.** `TestImagesTakeEveryExample` writes every example FAT can
  hold into an image. Its `SHA256SUMS` and ledger match the same run in
  memory. The example with a hard link is refused.
- **Pinned image.** `TestImageGolden` pins the image, residue and sums of
  `testdata/image/fat32.yaml`, the same on Windows and Linux.
  `TestImageTakesBulk` puts the bulk golden in an image.
- **Third-party readers.**
  - `TestFAT32ReadByGoDiskfs`, in the conformance module (go-diskfs, MIT, a
    test-only dependency there).
  - `TestImageReadBy7Zip`.
  - `TestImageCheckedByFsckVfat`.
  - `TestImageListedByTSK`, which also scores TSK with `--fail-under 1`.

  The three tool tests skip where the tool is absent. All four ran: 7-Zip on
  Windows 11; dosfstools 4.2 and The Sleuth Kit 4.12.1 in WSL Ubuntu 24.04,
  unpacked from their packages without installing them.
- **Driver and core.** Unit tests cover the driver's names, deletes, entry
  reuse, allocation policies, overwrites, directory growth, times, slack and
  renames. They also cover the allocator and the MBR, VHD geometry and VHD
  footer.

Deviations from the plan:

- **A smaller driver interface.** It has no `Plan`, `OnResize` or `Fold`
  hooks. Content is committed when a handle closes, and a name's validity
  and case folding are capabilities pre-flight checks. Links and streams
  get hooks when a driver needs them.
- **No image clock in `OpObserver`.** The executor stamps every object's
  times after each operation, so the driver's clock is only the image time,
  for what exists before the scenario stamps it.
- **`volume/image`** is a new package. It puts a driver and a container
  together for the command, and lays an image out for `--validate`.
- **The oracle's image scoring is pulled forward** from the NTFS landing, in
  part. Deleted entries are matched by address, but residue and slack are
  not yet categories of their own.
- **Choices made without a FAT volume to compare against.** Mounting one on
  Windows needs an administrator, so these follow what is known of Windows'
  FAT driver:
  - an 8.3 name with mixed case gets a long name and its upper-cased short
    name;
  - a rename writes the new entries before deleting the old;
  - a truncated rewrite takes new clusters;
  - a deleted entry keeps the high word of its start cluster.

  Short names skip characters outside ASCII, as Windows' NTFS short names
  do; Windows' FAT driver may map some through the OEM code page.
- **Not yet run:** Windows mounting the VHD and `chkdsk` on it (both need an
  administrator), and the Fedora VM. Its tools ran in WSL instead.

### ext4 disk images (bb4bcd6)

`--image-fs ext4` writes a scenario into an ext4 volume that fsagen builds byte
by byte (`volume/ext4`), in the same raw or VHD containers as FAT32, with
type `0x83` in the MBR. See _Disk images_ in the README.

**Format, as mke2fs makes it.**
- The empty volume is mke2fs 1.47's byte for byte, checksums included, when
  mke2fs is given the same UUID, hash seed and time. `TestFormatMatchesMke2fs`
  compares nine geometries: 1, 2 and 4 KiB blocks, from one group to eighteen,
  and two and three flex groups.
- The geometry is mke2fs's for the size:
  - its inode ratio and 5% reserved blocks;
  - a last group too small for its bookkeeping dropped;
  - sparse superblock and descriptor backups;
  - each flex group's bitmaps and inode tables placed as
    `ext2fs_allocate_group_table` places them;
  - unused groups left uninitialised;
  - lost+found grown to 16 KiB.
- The features are `filetype`, `extent`, `flex_bg`, `sparse_super`,
  `large_file`, `dir_nlink`, `extra_isize` and `metadata_csum`. That is
  mke2fs's ext4 set less the journal, `64bit`, `resize_inode`, `dir_index`,
  `huge_file` and `ext_attr`.
- The UUID, hash seed and inode generations are drawn from the seed, on the
  image's key.

**Writes, as Linux makes them.**
- All four times to the nanosecond, with the epoch bits that carry them past
  2038; the change time and creation time are the scenario's.
- Hard links, and symlinks: in the inode up to 59 bytes, else in a block.
- Extent trees in the inode, or in leaf blocks it indexes when a file needs
  more than four extents.
- Linear directories: a new name goes in the first entry with room, which it
  splits.
- New inodes from the parent's flex group. One deleted less than a minute
  before is skipped while there is another, as Linux does with no journal.
- A delete does what Linux has done since 5.14:
  - the entry is wiped, folded into the one before it;
  - the inode keeps its mode and times and gains a deletion time, which is
    also its change time;
  - its size, links, blocks count and extents' starts and lengths are
    zeroed;
  - its blocks are freed with their bytes in place.

**What is refused.** Pre-flight refuses streams, junctions, a time outside
1901 to 2446, a name over 255 bytes, and `lost+found` at the root. That last
uses a new `Caps.Reserved`.

**Records.**
- The run manifest's image block gives `uuid` in place of `serial`, which is
  now left out where it does not apply.
- Residue entries are `ext4_inode`, numbered as The Sleuth Kit numbers inodes,
  with `deleted`: the time of the delete.
- diff-oracle takes a deleted inode's change time from that.
- Time resolution is a nanosecond for all four times.

**Interfaces.**
- `target.OpObserver.BeginOp` now also takes the operation's time, which a
  driver that stamps times itself (`volume.Clocked`) is given.
- `volume.Volume` makes hard links and symlinks, through a driver's
  `volume.LinkDriver` and `Create`. Like the sandbox, it makes a link's
  missing parent directories.

**Tests.**
- `TestExt4ImageGolden` pins `testdata/image/ext4.yaml`'s image, residue and
  sums.
- `TestImagesTakeEveryExample` runs every example through both file systems,
  and on ext4 the hard-link example is taken. `TestImageTakesBulk` does the
  same for the bulk corpus.
- `TestExt4ObservedTimelineToTheNanosecond` scores fsagen's own reading of the
  image at 1.0 with no tolerance.
- Third-party readers, in the conformance module:
  - `TestExt4ReadByGoDiskfs`: go-diskfs reads every name, byte, link target,
    inode and link count back, checking checksums as it goes.
  - `TestExt4ReadByGoExt4`: go-ext4 (MIT, a test-only dependency there) does
    the same. It refuses symlinks short enough to live in the inode, so
    those are checked by their entries.
- External tools, opt-in:
  - `TestExt4CheckedByE2fsck`. `e2fsck -fn` also checks every volume the
    driver's unit tests make, wherever e2fsprogs is installed.
  - `TestExt4ListedByTSK` finds every deleted inode as an orphan, and scores
    TSK's bodyfile with `--fail-under 1`.
- All of them ran in WSL Ubuntu 24.04, with e2fsprogs 1.47.0 and The Sleuth
  Kit 4.12.1.

Deviations from the plan:

- **`flex_bg` and `metadata_csum` are in from the start.** The plan put them
  in a follow-up. Neither Go reader reads ext4 without them: go-diskfs
  v1.9.3 checks inode checksums whatever the features say, and go-ext4
  requires `flex_bg`. Both are also what mke2fs makes by default.
- **The plan said a deleted name's bytes stay behind.** Since Linux 5.14,
  `ext4_generic_delete_entry` zeroes the entry, so nothing of the name is
  left, and fsagen does the same. The deleted inode is what remains, and The
  Sleuth Kit lists it as an orphan.
- **The Sleuth Kit 4.12.1 lists no orphan at all on a volume where a
  directory was deleted.** It fails to open the emptied directory inode while
  looking for orphans. The ext4 fixture therefore deletes no directory; the
  driver's tests do.
- **An image now has a clock.** M4.2.1 gave `OpObserver` none. ext4 stamps
  deletions and changes itself, so the executor passes each operation's time.
- **Placement is not Linux's.** Blocks come from fsagen's allocator (next-fit
  or first-fit), not mballoc. Directories get inodes as files do, not
  through Orlov.
- **A rename onto an existing name** removes that name, then adds the new
  one. Linux reuses the entry in place.

### NTFS disk images (a9ad8cb)

`--image-fs ntfs` writes a scenario into an NTFS volume that fsagen builds byte
by byte (`volume/ntfs`), in the same raw or VHD containers, with type `0x07` in
the MBR. This is the first of the plan's three NTFS landings (M4.2.3a). See
_Disk images_ in the README.

**Format, as mkntfs makes it.**
- The empty volume is mkntfs 2022.10.3's byte for byte, given the same serial
  number, partition start and time (its `-T`). `TestFormatMatchesMkntfs`
  compares nine geometries, 3 to 64 MiB, with 512-byte to 64 KiB clusters and
  a label. Two things are masked:
  - the boot code, which fsagen does not write;
  - the padding of attributes and index entries, which mkntfs leaves holding
    whatever its buffers held.
- The geometry and placement are mkntfs's:
  - `$MFT` at 16 KiB after its bitmap;
  - `$MFTMirr` and `$LogFile` in the middle of the volume, the log sized for
    the volume and filled with `0xFF`;
  - the root's descriptor and index block, `$AttrDef`, `$Bitmap`, `$SDS` and
    `$UpCase` from the end of the MFT zone;
  - records 0 to 26 with their attributes, instance numbers and descriptors.
- `$UpCase` is the table Windows 8 and later write (the one mkntfs writes; its
  MD5 is the Windows 8 one ntfs-3g records), kept as 134 runs, with its CRC-64
  in `$UpCase:$Info`. `$AttrDef` is Windows' table.
- The 64-bit serial is drawn from the seed, on the image's key. FAT32's 32-bit
  serial is drawn as before, so no FAT32 image changes.

**Writes, as Windows makes them.**
- A record from 64 up for each new object, with a 72-byte
  `$STANDARD_INFORMATION`, a `$FILE_NAME` in the Win32 namespace (Win32 and DOS
  for a valid upper-case 8.3 name) and `$DATA` or `$INDEX_ROOT`.
- Two security descriptors are added to `$Secure` the first time they are
  needed, a file's and a directory's: owned by the Administrators, with the ACEs
  they inherit from the root, filed in `$SDS` twice 256 KiB apart, in `$SDH`
  by hash and in `$SII` by ID.
- Content in the record while it fits, then in clusters for good; a truncated
  rewrite takes new clusters; the last cluster is zeroed past the end.
- `$MFT` grows a record at a time, its clusters 16 records at a time after its
  last one, and `$MFTMirr` follows its first records.
- A directory's entries in `$INDEX_ROOT` until the record is full, then all in
  one index block, with `$BITMAP` and `$INDEX_ALLOCATION`.
- All four times to 100 ns; `$FILE_NAME`'s times at birth and on a rename, as
  the model has them.
- Every record and index block written with the next update sequence number.
- A delete clears the record's in-use flag and moves its sequence number on,
  and leaves its attributes; frees its clusters with their bytes; and takes
  its entry out of the index, the entries after it moving up and leaving their
  old bytes past the end.
- A mode without the owner's write bit sets the read-only attribute, as Go's
  `os.Chmod` does on Windows.

**What is refused.** Pre-flight refuses streams, links, junctions, slack, a
timestomp's `$FILE_NAME` times, a time before 1601, a name Windows forbids, and
NTFS's own names at the root in any case. `Caps.Reserved` is now matched
without regard to case on a volume that folds case. The slack refusal now says
which images keep slack.

**Records.**
- The run manifest's image block gives the 64-bit `serial` as 16 hex digits.
- Residue entries are `ntfs_mft_record`, numbered as The Sleuth Kit numbers
  records, with `seq`: the sequence number the delete left.
- Time resolution is 100 ns for all four times.

**Tests.**
- `TestNTFSImageGolden` pins `testdata/image/ntfs.yaml`'s image, residue and
  sums, the same on Windows and Linux.
- `TestNTFSObservedTimelineTo100ns` scores fsagen's own reading of the image at
  1.0 with no tolerance.
- `TestNTFSRefusesWhatItCannotHold` covers the refusals above.
- `TestImagesTakeEveryExample` and `TestImageTakesBulk` run NTFS too.
- The driver's own tests cover the plan's geometry, `$Secure`, resident and
  non-resident content, the delete, record reuse, `$MFT`'s growth, the move to
  an index block, the rename and names. Where The Sleuth Kit and ntfs-3g are
  installed, `fls` and `ntfsls` read every volume they make.
- Five deliberate breakages were each caught by those tests and the golden:
  keeping the in-use flag, keeping the sequence number, writing the index
  block from zeros (no slack), not rewriting `$FILE_NAME` on a rename, and
  freeing no clusters.
- Third-party readers:
  - `TestNTFSReadByGoNTFS` (conformance module): go-ntfs walks the indexes and
    reads every name, byte, record number, link count and time back, bare and
    in a VHD, and each deleted record with its sequence number and name. A
    one-tick shift in how times are written and read, which fsagen's own
    reader agreed with, was caught by it.
  - `TestImageReadBy7Zip` now extracts the NTFS fixture too.
  - `TestNTFSListedByTSK` finds every file and every deleted record under its
    name, and scores TSK's bodyfile with `--fail-under 1`.
- All of them ran in WSL Ubuntu 24.04, with ntfs-3g 2022.10.3 and The Sleuth
  Kit 4.12.1; `ntfsinfo` and `ntfsfix -n` accept the fixture's image too.

Deviations from the plan:

- **Directories hold one index block, not none.** The plan's flat volume would
  keep every directory in its `$INDEX_ROOT`, but mkntfs's root already lives
  in an index block, so this landing writes one. Splitting it, for a directory
  bigger than one 4 KiB block, is M4.2.3b. Until then such a directory stops
  the run when it fills, and no image is written; three examples do that.
  _NTFS directory indexes_, below, lifts this.
- **No boot code.** mkntfs's is GPL; fsagen writes none, so Windows cannot boot
  from the volume, which it could not anyway.
- **Records count from 64, and `$MFT` grows 16 records at a time,** as
  libntfs-3g does. Where Windows puts records and grows `$MFT` cannot be read
  without an administrator.
- **No log.** `$LogFile` stays as mkntfs left it and every log sequence number
  is 0. Windows starts the log afresh when it mounts such a volume.
- **The residue of a delete is the record and its clusters.** The index entry's
  old bytes are left as index slack, as the plan says, and tested, but they are
  not a residue fact: entries move up over a removed one, so what is left is
  not the removed entry's bytes at a fixed place. A rename records no residue.
- **`$FILE_NAME` sizes follow the content,** in the record and the index alike.
  Windows updates only the index's copy, and lazily.
- **Not checked against Windows itself.** chkdsk and mounting the image need an
  administrator, and ntfs-3g's `ntfssecaudit` needs root; neither is available
  here. Which names Windows files in the Win32 and DOS namespace with short
  names off is taken from its documented behaviour, not observed.

### NTFS directory indexes (39e5ee1)

The second NTFS landing (M4.2.3b). A directory's `$I30` index is now a B-tree
of 4 KiB index blocks, as deep as it needs to be, so an NTFS directory holds
any number of entries. The three examples that stopped on NTFS
(`playbook-comprehensive-ransomware`, `playbook-insider-threat-exfil` and
`playbook-malware-lifecycle`) now make images, and `TestImagesTakeEveryExample`
runs every example on NTFS.

**The index changes as libntfs-3g changes one.** Where Windows splits and
merges blocks cannot be read without an administrator, so libntfs-3g
2022.10.3's `index.c` is the reference, as it already was for where records
go. `TestIndexMatchesLibntfs3g` shows the result is libntfs-3g's, node for
node.
- **Root.** The root's entries stay in the record while it keeps 120 bytes
  free (it used to be until the record was full). Past that, they move to a
  new block, and the root points there.
- **Splits.** A full block splits at its median entry, counted by entries:
  the entries after it go to a new block, the median goes up into the parent
  in front of the entry that pointed to the block, and the block keeps those
  before it. A full parent is split first, and a full root moves to a block,
  which makes the tree a level deeper. The insert then starts over.
- **Removals.**
  - An entry in a node with children is replaced by its successor, the first
    entry of the leftmost leaf after it.
  - A leaf left empty is freed. The parent's entry that pointed to it is
    taken out and filed again from the top; if that is the end entry, the
    entry before it takes its place.
  - A parent left with no entries goes too. The root becomes a leaf again,
    keeping its `$BITMAP` and `$INDEX_ALLOCATION`.
- **Blocks.**
  - A new block takes the lowest VCN free in `$BITMAP`, which grows 8 bytes
    at a time. `$INDEX_ALLOCATION` grows after its last cluster when a block
    is first written, and never shrinks.
  - A new block is written whole, from zeros, with update sequence number 2,
    as libntfs-3g first writes one.
  - A changed block is written once per operation, over its last image, with
    the next number.
  - A freed block is not written again. It stays on disk with every name it
    held.
- **Records.** A directory's record is written when its root, its times or
  the attributes that map its blocks change. A file's write no longer
  rewrites its parent's record when its entry is in a block.

**Reader.** fsagen's NTFS reader also checks, for every block it walks, that
`$BITMAP` marks it in use and that it names its own VCN. It checks that each
entry points to a block exactly when its node says it has children.

**The NTFS image golden is re-recorded.** The fixture's `image_sha256` moved.
Its residue and `SHA256SUMS` did not. The bytes moved because:
- a root moves to a block with 120 bytes still free;
- new blocks start at update sequence number 2;
- a change in a block no longer rewrites the directory's record.

NTFS images have not been released, so the generator version stays 7.

**Tests.**
- `TestIndexMatchesLibntfs3g` runs a seeded workload of about 6,000
  operations in five phases:
  - 150 names at the root;
  - 3,000 in one directory, three levels deep;
  - 60 in a nested directory;
  - thousands of removals and re-adds;
  - emptying a directory.

  After each phase, every directory's tree is compared with libntfs-3g's:
  - each block's entries (how many, a checksum of their names and the
    first);
  - the VCNs;
  - `$BITMAP`;
  - the size of `$INDEX_ALLOCATION`;
  - the root's allocated size.

  `volume/ntfs/testdata/libntfs3g-index.txt` records libntfs-3g's trees. A
  small C harness in `volume/ntfs/testdata/libntfs3g` (its header has the
  `gcc` line) runs the workload with libntfs-3g's `ntfs_create` and
  `ntfs_delete`. With `FSAGEN_NTFS_HARNESS` naming the built harness and
  `mkntfs` on the path, the test runs libntfs-3g live, and `-update`
  re-records the file.
- `TestIndexGrowsAndShrinks` grows a directory of long names to three levels
  and back to empty, reading it back at every step. It checks that freed
  blocks are cleared in `$BITMAP` and still hold their names, and that the
  lowest freed VCN is the next one taken.
- `TestIndexSuccessorThatDoesNotFit` removes entries whose successors are too
  long for their node or for the root's record, so that a block must split,
  or the root move, before the removal.
- `TestIndexMovesToBlock` now checks the 120-byte rule.
- `TestNTFSReadByGoNTFS` adds an image of 700 long names in two directories,
  234 of them deleted. go-ntfs reads it whole and finds the big directory's
  index spanning 20 blocks or more.
- `fls` and `ntfsls` read every volume the driver's tests make, the
  multi-level ones included.
- Six deliberate breakages were each caught:
  - splitting one entry early;
  - no 120-byte reserve;
  - zeroing freed blocks;
  - dropping an entry taken out for re-filing;
  - always putting new blocks at the end;
  - a split keeping its block's old end pointer.

Deviations from the plan:

- **libntfs-3g, not Windows, is the reference** for splits and merges, as for
  record numbers. chkdsk would need an administrator.
- **The comparison's names are at most 15 characters.** A longer name can grow
  a directory's record past 1 KiB in one step. libntfs-3g then moves
  `$INDEX_ROOT` out to an extension record, behind an `$ATTRIBUTE_LIST`, and
  `ntfsinfo` reports the result as corrupt. fsagen moves the root's entries to
  a block instead, as it does when 120 bytes would not stay free. Long names
  are covered by fsagen's own tests, and by go-ntfs, The Sleuth Kit and
  ntfs-3g reading the result.
- **The harness opens a directory once per operation.** Looking up a whole
  path opened the directory a second time. libntfs-3g's inode cache then kept
  a stale copy of the directory's record, and a later removal wrote it back.
  The result was an entry for a deleted record in place of a live one; it
  surfaced at the 929th removal of the comparison. The harness looks the name
  up in the directory it already has open, and libntfs-3g agrees with fsagen
  from then on.
- **Index slack and freed blocks are still not residue facts**, as in the
  first NTFS landing. _NTFS streams, links, `$FILE_NAME` times and slack_,
  below, makes them so.

### NTFS streams, links, `$FILE_NAME` times and slack (3697fb1)

The third NTFS landing (M4.2.3c), the last of the roadmap's. An NTFS image
now holds what a live NTFS volume holds, and what no live volume lets a
program write. Pre-flight no longer refuses streams, hard links, symlinks,
junctions, slack or a timestomp's `fn_` times on an NTFS image, and
`playbook-macro-phish`, the example with a hard link, now makes one.

**What the driver writes.**
- **Streams** are named `$DATA` attributes, in the record while they fit
  and in clusters once they do not. Writing one replaces it, its old
  clusters left as `overwrite` residue. Content that outgrows its record
  moves to clusters itself, as libntfs-3g moves the attribute being resized;
  a record that still does not hold its attributes, as when a hard link adds
  a name, moves its largest resident content out. A directory takes a
  stream too. A deleted file's streams leave their clusters as residue of
  their own.
- **Hard links** are further `$FILE_NAME` attributes of the record, in the
  POSIX namespace, each placed after those whose values sort before it byte
  by byte, as libntfs-3g places an indexed attribute. The record's link
  count follows. Each name has its own `$FILE_NAME` times, a new one the
  file's own at that moment, and its own entry in its directory's index.
  Removing a name drops its `$FILE_NAME` and entry and keeps the record;
  renaming one files it again in the Win32 namespace.
- **Symlinks and junctions** are reparse points: an empty file, or an empty
  directory for a directory symlink and a junction, with a `$REPARSE_POINT`
  holding the data the live Windows target writes (both now build it in
  `internal/reparse`) and the reparse flag in `$STANDARD_INFORMATION`.
  - The directory's entry carries the flag and the tag. The record's own
    `$FILE_NAME` carries them only once a rename writes it anew, as
    libntfs-3g, and Windows, set a reparse point on an object already made.
  - Each is filed in `$Extend\$Reparse`'s `$R` index by tag and file
    reference, and taken out when it is deleted. `$R` is a B-tree like a
    directory's, on the same code, which now takes view indexes too.
  - A junction's target is written on `C:`. An image has no drive letter;
    `C:` is the one a system volume has.
- **`$FILE_NAME` times.** A timestomp's `fn_` times are set in the record
  and the directory's index alike, for the name it names. The settle pass
  sets every name's `$FILE_NAME` times from the model, as it sets the other
  times; one that sets the times a name already has writes nothing. The
  `FilenameTimes` capability is true, so the run manifest says
  `filename_times_controlled: true` and a `stomped` fact `fn_controlled:
  true`.
- **Slack** is exact, written in the rest of the file's last cluster and
  recorded `verified: true`. A file of 1 KiB or less is refused on NTFS
  images as on live NTFS: it may stay in its record, with no cluster at
  all. The rule now keys on a new capability, `ResidentData`, which both
  claim.
- **Index entries left behind** are a new kind of residue,
  `ntfs_index_entry`: an entry a delete or a rename took out of a
  directory's index whose bytes are still whole in one of its index blocks.
  That is past the entries of a block in use, anywhere in a block the index
  freed, or anywhere in a deleted directory's blocks. Its `number` and `seq`
  are the file reference it held, and `offset` where it lies. Residue is
  now listed in the order of the operations that left it.

**What the reader checks.** fsagen's NTFS reader reads streams, reads links
as links without going through them, and reports each name's `$FILE_NAME`
times. It checks that `$R` files every reparse point the tree holds, under
its tag and file reference, in order, and nothing else.

**Interfaces.** `target.Meta` gains `FileName`, the times of the name's
`$FILE_NAME`, and `target.Caps` gains `ResidentData`. A new optional
`target.FilenameTimer` sets them; `volume` gains `StreamDriver` and
`FileNameDriver`, and a `Volume` now holds streams and junctions.
`internal/memtarget` keeps `$FILE_NAME` times per name, as they are set.

**The image clock.** A target that keeps times of its own is now told an
operation's time as the model has it (`compile.Op.Clock`): for an email, its
`Date` rather than the playbook's time. Only an email's own image times
change, and no golden image holds an email.

**Timelines.** Where the run sets `$FILE_NAME` times (an NTFS image), each
name the run left has a `$FILE_NAME` entry of its own in a modelled
timeline, with those times, as The Sleuth Kit lists one; an observed
timeline reads them from the image. The bodyfile, MACB and text formats
name it `path ($FILE_NAME)`, in TSK's order (after a stream, before
` -> target`); the CSV gives it the type `filename`, the JSON lines
`"file_name": true`, and Timesketch `"attribute_name": "$FILE_NAME"`. The
format goldens are re-recorded with a `$FILE_NAME` entry of a file and of a
link.

**diff-oracle.**
- A seventh category, `filenames`, scores the times of each name's
  `$FILE_NAME`. They are expected where they are known: those a timestomp
  set on an image (kept when a directory above the name moves, forgotten
  when the name itself moves), and every name's from a `--model` that lists
  them. A hard-linked file's record holds one `$FILE_NAME` per name, and a
  tool may give any of them for any name, as The Sleuth Kit gives one for
  all: a row is scored against the name whose times it agrees with best.
- `$FILE_NAME` rows of deleted entries, or of names the run did not leave,
  are still set aside and counted.
- A directory's `.` and `..` entries are set aside as the volume's own; The
  Sleuth Kit lists a directory's streams under its `.` as well as its name.
- A row for a stream of a deleted entry found by its address is set aside
  and counted (`deleted_streams`), not taken for the entry listed twice.
- The golden report and scorecard are re-recorded with the new category.

**Tests.**
- The driver's own: `TestStreams`, `TestHardLinks`, `TestReparsePoints`,
  `TestReparseIndexShrinks`, `TestFileNameTimes`, `TestSlack`,
  `TestIndexEntryResidue` and `TestIndexEntryResidueInFreedBlock`. `fls` and `ntfsls` read every volume they make.
- `TestReparseIndexMatchesLibntfs3g`: the libntfs-3g harness gains an `s`
  operation that makes a symlink with libntfs-3g's
  `ntfs_set_ntfs_reparse_data`. Seventy symlinks, then half removed, then
  the rest: `$R` is libntfs-3g's after each, root, blocks and keys, and a
  symlink's record, flags, reparse data and `$FILE_NAME`s are too.
  `volume/ntfs/testdata/libntfs3g-reparse.txt` records libntfs-3g's.
- `TestNTFSSetsFileNameTimesAsTheModel`: every example's NTFS image, with
  the settle pass kept from setting `$FILE_NAME` times, still verifies. The
  driver sets each name's times where the model says NTFS does; the settle
  pass sets them only for a target, the in-memory one, that keeps none of
  its own. It is how the email clock above was found.
- `testdata/image/ntfs.yaml` gains streams on a file and a directory,
  resident and not; hard links, one losing a name; a file symlink, a
  directory symlink and a junction, and a symlink deleted; a timestomp of
  `$FILE_NAME` times; slack; a stream deleted with its file; and a directory
  whose index block is freed with an entry in it. Its golden is re-recorded.
- `TestNTFSObservedTimelineTo100ns` scores fsagen's reading of that image
  with the modelled timeline as the model: files, streams, times, hashes,
  links and `$FILE_NAME` times, all at 1.0 with no tolerance.
- `TestNTFSReadByGoNTFS`: go-ntfs reads each name's record, so that a hard
  link's names share one; its `$FILE_NAME` times to the 100 ns; every
  stream, byte for byte; and each link's reparse data. go-ntfs carves
  every `ntfs_index_entry` the answer key names from the directory's index
  blocks. go-ntfs lists a record once per directory under one of its names,
  so the test now takes each name from the record's own `$FILE_NAME`s.
- `TestImageReadBy7Zip`: 7-Zip extracts the streams, makes the symlinks and
  junction links with their targets, and the hard link a second name of
  one file (`-snld` lets it make `../Logs`).
- `TestNTFSListedByTSK` scores `fls -r -m` with the modelled timeline as
  the model, `$FILE_NAME` times included: every category is perfect but for
  the one thing below.
- Thirteen deliberate breakages were tried. Twelve were caught, each by a
  test other than the golden. The thirteenth, a timestomp not writing its
  `fn_` times itself, changes nothing: the settle pass writes the same
  times with as many writes, so the finished image is the same.

**Found on the way: The Sleuth Kit lists a freed index block's entries as
files that are there.** TSK 4.12.1 reads every index block
`$INDEX_ALLOCATION` maps, without `$BITMAP`, and takes an entry within a
block's used length as allocated. libntfs-3g frees a block by clearing its
bit and leaves it as it was, so the entry fsagen's fixture leaves in
`Cache`'s freed block is, to TSK, a live file, and its deletion is missed.
`TestNTFSListedByTSK` pins exactly that. go-ntfs reads such a block the same
way, but its listing skips records not in use.

Deviations from the plan:

- **A hard link's namespace is POSIX, taken from `dir /x`, not read from a
  disk.** Windows gives a hard link no short name where short names are on
  (on the dev box's C:), which a Win32 name would get; reading the
  namespace itself needs an administrator. libntfs-3g makes links POSIX
  too.
- **Reparse flags reach the record's `$FILE_NAME` only on a rename**, as
  libntfs-3g writes them. `$FILE_NAME` sizes still follow the content in
  the record and the index alike, as before.
- **A junction points at a path on `C:`.**
- **The settle pass sets `$FILE_NAME` times on every target that claims
  them**, as it sets the other times, rather than only a timestomp setting
  them; on an NTFS image it changes nothing, which
  `TestNTFSSetsFileNameTimesAsTheModel` shows.
- **Index entries are residue only where they are whole in an index
  block.** An entry partly overwritten, or left in the slack of an
  `$INDEX_ROOT` in its record, is not looked for.
- **A deleted entry's `$FILE_NAME` is in no modelled timeline,** so it is
  not scored; tools list it, and diff-oracle sets it aside.
- **libntfs-3g is compared for file symlinks only.** It makes every name
  POSIX, so a hard link's record would not compare. Directory symlinks and
  junctions go through the same `$R` and reparse-point code, and are checked
  by fsagen's reader, go-ntfs, 7-Zip and ntfs-3g's tools, not against
  libntfs-3g.

### Partition tables and VHD footers from libtable and libvhdi (b86bb2c)

fsagen now uses the owner's own parsers, libtable v0.2.3 and libvhdi v0.4.1,
for the MBR and the VHD footer. Before, it carried its own copies of their
codecs. Both modules are pure Go with no dependencies, and neither raises the
`go` line. No byte an input produces changes.

- `volume/container` builds its MBR entry with `libtable.MBREntry` and
  `libtable.CHS`. It takes the offsets, the `0xAA55` signature and the
  partition types from libtable's constants. Its own `chs` is gone.
- The VHD footer is a `types.FileFooter`. Its geometry comes from
  `types.CHSGeometry`, its timestamp from `types.Timestamp`, and its checksum
  from `types.FooterChecksum`. fsagen's `vhdGeometry`, its epoch and its
  exported `Checksum` are gone.
- `volume/container`'s tests read what it writes back through `libtable.Parse`
  and `libvhdi.OpenVHD`, rather than at hard-coded offsets. libvhdi opens a
  fixed disk only when its footer checksum holds.

### FAT32 read back through libfat (5ba825f)

FAT32 images are now read back by libfat v0.3.3, the owner's own FAT parser.
fsagen's 350-line reader in `volume/fat/reader.go` becomes an adapter over it.
No byte an input produces changes.

- **The reader** opens the volume with `Strict` and `CacheFAT`, and lists each
  directory with `ExcludeDeleted`. These are now errors, each located at the
  record at fault:
  - a chain that runs into a free cluster or is shorter or longer than its
    size;
  - a broken long-name sequence;
  - a `.` or `..` out of place;
  - a duplicate name;
  - FAT copies that differ.

  fsagen keeps its own duplicate-name check by `pathpolicy.FoldKey`, its name
  sorting, and The Sleuth Kit's entry addresses, now computed from libfat's
  `Geometry`. The reader no longer refuses a FAT32 layout that fsagen does not
  write itself.
- **The writer** takes the directory-entry, attribute, NTRes, long-name,
  FSInfo and boot-sector constants from libfat. It encodes times with
  `libfat.EncodeDateTime` and takes long-name checksums from
  `libfat.LFNChecksum`. fsagen's copies are gone. Planning, 8.3 name
  generation and long-name entry building stay in fsagen. libfat's
  `ValidShortName` accepts more than Windows generates, so `names.go` keeps
  its own rules.

### ext4 read back through libext (4efaec9)

ext4 images are now read back by libext v0.4.1, the owner's own ext parser.
fsagen's 434-line reader in `volume/ext4/reader.go` becomes an adapter over
it. No byte an input produces changes.

- **The reader** opens the volume with `Strict` and builds the tree in one
  `WalkDirWithInode` pass. Strict checks every metadata checksum, including
  each extent block's and directory block's tail. These are also errors:
  - a hole, an unwritten run or a short block map in what is read;
  - a duplicate name;
  - a name whose inode has no links or a deletion time.

  fsagen keeps its name sorting and leaves out lost+found. libext reports a
  time stored as two zero words as no time; the reader maps that back to
  1970, as the kernel reads it. The reader no longer refuses features or
  geometries that fsagen does not write itself.
- **The writer** takes these from libext:
  - the feature, mode, file-type, flag, extent and directory-tail constants;
  - `CRC32C`, `MetadataSeed`, `SuperblockChecksum`, `GroupDescChecksum`,
    `InodeChecksum`, `BitmapChecksum`, `ExtentTailChecksum` and
    `DirTailChecksum`;
  - `EncodeTime`, `DecodeTime`, `MinTime` and `MaxTime`;
  - `HasSuperBackup` and `DirRecLen`.

  fsagen's crc32c table and seeds, its time codec and its sparse_super rule
  are gone. `encodeTime` still writes the zero time as two zero words, where
  libext would clamp it to `MinTime`. The superblock, descriptor and inode
  encoders, the table placement and `Plan` stay in fsagen.

### NTFS read back through libntfs (6f649cf)

NTFS images are now read back by libntfs v0.3.5, the owner's own NTFS
parser. fsagen's 671-line reader in `volume/ntfs/reader.go` becomes an
adapter of 345 lines over it. No byte an input produces changes.

- **The reader** opens the volume read-only and `Strict`, and lists each
  directory with `ReadDir`. Strict makes these errors:
  - a torn record or index block;
  - an index out of collation order, a block on no boundary or reached
    twice, a node flag out of step, or a `$BITMAP` that disagrees with the
    blocks the tree reaches;
  - an entry whose record is not in use, has another sequence number, or
    has no `$FILE_NAME` for it in that directory;
  - a directory flag out of step with the record's `$I30`;
  - a `$DATA` whose runs do not cover its allocated size.

  `VerifyReparseIndex` checks that `$Extend\$Reparse`'s `$R` files exactly
  the volume's reparse points, each under its tag. fsagen keeps its name
  sorting, leaves out the root's system files and names in the DOS
  namespace alone, and still checks that a reparse point's record carries
  the reparse flag. libntfs reads a time of 0 as no time; the reader maps
  it back to 1601, as NTFS reads it. The reader no longer refuses an MFT
  record size fsagen does not write itself.
- **The writer** takes these from libntfs:
  - the record, attribute, flag, namespace, collation, index and `$AttrDef`
    constants, and `RecordSize` and `IndexBlockSize`;
  - `ProtectFixup` and `ApplyFixup`, `EncodeRunlist`, `TimeToFiletime` and
    `FiletimeToTime`;
  - `DefaultUpCase`, which is the `$UpCase` table it writes and collates
    names by, and `CollateULong` and `CollateULongs` for `$R`, `$SII` and
    `$SDH`.

  `volume/ntfs/upcase.go` and fsagen's runlist, fixup and FILETIME codecs
  are gone. `internal/reparse` keeps only how Windows names a target, and
  lays out and reads the bytes with libntfs's reparse codecs. Record,
  attribute and B-tree building, `$Secure`, `$AttrDef`, `Plan` and the
  operations stay in fsagen.
- **The index tests** read each node through `ReadIndexRoot`,
  `ReadIndexBlock` and `IndexBitmap`.

### Windows artifacts write FILETIMEs with libntfs (330b824)

The `.lnk`, prefetch, `.evtx` and registry generators in `libgen` now write
their FILETIMEs with `libntfs.TimeToFiletime`, as the NTFS writer does.
`libgen`'s own `filetime` is gone, and so are the decoders its tests and
`manifest`'s kept. `MinFiletime` and `MaxFiletime` stay, defined through
`libntfs.FiletimeToTime`, because input checks use them. No byte an input
produces changes. Chrome's history times count microseconds, not FILETIME
ticks, and keep their own conversion.

### Verified on

Windows 11 (26300) and Ubuntu 24.04/ext4 under WSL2, at `330b824` with this
release's documentation edits.

- **Both hosts.** `go vet`, `gofmt`, `go mod tidy -diff` and `go test -race
  ./...` passed, and so did the conformance module's vet, tidy and `-race`
  tests. The goldens ran at 32 subtests and 0 skips for
  `TestExampleContentGoldens|TestDryRunGoldens`, and 2 and 0 for
  `TestBulkGoldens`.
- **Windows.** The gate also built all eight cross-compiled targets.
- **Ubuntu.** These ran with their tools present:
  - The Sleuth Kit 4.12.1, through `TestImageListedByTSK`,
    `TestExt4ListedByTSK` and `TestNTFSListedByTSK`;
  - e2fsprogs 1.47.0 (`TestExt4CheckedByE2fsck` and
    `TestFormatMatchesMke2fs`);
  - dosfstools (`TestImageCheckedByFsckVfat`);
  - ntfs-3g 2022.10.3 (`TestFormatMatchesMkntfs`);
  - the libntfs-3g harness (`TestIndexMatchesLibntfs3g` and
    `TestReparseIndexMatchesLibntfs3g`);
  - util-linux (`TestUtmpReadByUtilLinux`).

  The 16 tests that skipped there all need Windows, 7-Zip, olevba or
  `ausearch`.
- **End to end, by hand.** The NTFS fixture was built through the command
  line and listed with `fls -r -m`, then scored by `diff-oracle` with and
  without `--model`. Recall was 1.0 in every category except one known
  case: the entry TSK reads from a freed index block. Every residue extent
  in the answer key read back byte for byte. `icat` recovered each one whose
  MFT record survived, including a deleted file's alternate data stream.
- **Earlier commits.** Earlier commits in this release also ran under
  Windows 11 and WSL. 7-Zip, Word, Excel and Windows' own readers ran on
  Windows (see each section).
- **Not run.** macOS and FreeBSD are cross-compiled by the gate and never
  run, because there is no machine for either. Mounting an image in Windows
  and running `chkdsk` both need an administrator, and were not done.

## v0.2.0 — the bulk corpus becomes answerable for itself (2026-10-02)

Generator version **6**, and the first tagged release whose output differs from
its predecessor's. The bulk generator hand-built its own email and its own PDF
instead of using the builders the rest of fsagen uses, and it was the one part of
the tool with no recorded bytes behind it — so what it wrote was wrong in small
ways *and* unguarded. Both are fixed here.

Nothing a manifest or a playbook writes changes. Of the 135 golden files recorded
for v0.1.0, 129 are byte-identical under this generator. The other six are
fingerprint fixtures whose lines were **reordered** by a fix to the test
harness's own sort key; the bytes they describe are unchanged. So only bulk mode
writes different bytes, and only for three of its twenty-one kinds — `.eml`,
`.mbox` and `.pdf`. A corpus you compare against needs regenerating only if it
came from `--bulk`.


### The bulk eml, mbox and pdf come from the real builders (e5dd74f)

The bulk corpus wrote its own email and its own PDF. `genEml` and `genMbox`
assembled RFC 5322 with `fmt.Sprintf`; `genMbox` dated its `From ` separator in
RFC 5322 form rather than ctime, and never escaped a body line beginning
`From `, which is how one message comes to be read as two. `genPdf` hand-rolled
gofpdf beside `RenderPDF`, never checked `pdf.Err()`, and placed its 25 lines at
fixed coordinates starting at y=0 — above the top of the page, so the first line
was invisible. All three now go through `email.Build`, `email.ToMbox` and
`RenderPDF`, the same builders the `email` action and the `pdf` format use, so a
generated message carries canonical folded headers and a Message-ID and a
generated PDF is paginated with margins.

That changes generated bytes, so `constant.GeneratorVersion` is **6** and the
goldens are re-recorded under `testdata/golden/v6/`. All 135 of them are
byte-identical to v5's, because no example uses bulk mode: the bulk corpus — the
largest thing fsagen writes — has no golden coverage at all, and nothing in the
suite would have caught this change.
`TestBulkEmailAndPdfComeFromTheSharedBuilders` now covers the three generators,
which had no test between them. `testdata/golden/v5/` is no longer read by any
test; removing it is the owner's call.

The three "50 timestamped lines" loops behind `log`, `jsonl` and `syslog` are one
`timestampedLines` helper. That part is byte-identical, which was checked by
running the goldens against it before the version moved rather than asserted
afterwards. `genLog` draws its event before its user, which is not the order the
two are printed in, so the draws stay where they were and a comment says why.
The email format switch in `manifest` compares against `spec.FormatEML` and
`spec.FormatMbox` rather than the bare strings it had been left with.

Verified on both platforms: vet, gofmt, `go mod tidy -diff`, the eight
cross-compiled builds and `go test -race ./...` on Windows 11, and the same on
Ubuntu 24.04/ext4 under WSL2 — where the race detector had never run before,
every earlier Linux run having used a `CGO_ENABLED=0` cross-build. 30 golden
subtests and 0 skips on each. `./build.sh` also ran end-to-end on a Linux host
for the first time: 6/6 targets, checksums written, and its smoke test reports
`generator version 6`.

### A typed action and format vocabulary, and the last of the polish (5e9dbb3)

Actions and formats were bare strings in about 250 places across eight packages,
and nothing but a test tied the dispatch tables to the closed set. `spec` now
declares `ActionName` and `Format` with a constant per value, and
`spec.Operation` carries those types: `compile.Fields`, `Required`, `Formats`,
the simulator table, the executor table and the answer key are all keyed off
them, so renaming an action is a compile error at every mention rather than a
value nothing matches at run time, and an action can no longer be passed where a
format is wanted. `spec.Actions` replaces `compile.Actions`, beside the
constants it holds. The published JSON Schema, the ledger, the dry-run listing
and all 135 goldens are byte-identical: a named string type marshals as its
string.

The binary writers were four near-identical families, two of which (`put32` and
`putBE32`) differed by three characters for opposite byte orders. Every one is
gone: PE, MP4 and PNG append through `encoding/binary` with the order named at
the call site, and the zip headers keep one buffer pair, now called `putLE16`
and `putLE32`. `BuildZip` was the longest function in the repo and is now
eighteen lines, with each member's header fields worked out once and written
twice from one struct rather than twice from scratch.

Smaller things, each a place where two copies could drift or a number meant
something it did not say: `timeline.Formats` is derived from the writers table
it claimed to be derived from; `Sources.ReadFile` and `Check` share one
path-resolving step instead of two copies of it and of a 100-character error
string; `compile.Load` releases the source root on one deferred path rather than
seven; the settle pause goes through an injected clock, so the retry test
asserts which pauses were taken without taking them; the Windows NT opens share
one `ntOpen`, and the suspend-access-time sentinel is named once; `100` is
`tick`, `1e7` is `ticksPerSecond`, and `1<<48-1` is `mftRecordMask`; the
platform's permission-bit question moved to `sandbox`, where the other platform
answers live; `contains` is `slices.Contains`; and `main` uses
`sandbox.FileMode`/`DirMode` rather than raw octal. `schema.nestedDefs` gained
the covering test it never had, which catches a refinement naming a field the
struct does not have — the silent half of the mistake its type assertions used
to make loudly.

### The release scripts take the version, and strip what they build (5e9dbb3, bd5e22c)

`./build.sh v0.1.0` and `.\build.ps1 v0.1.0` build that version: it names every
asset and is stamped into the binaries with `-ldflags -X`, so `fsagen --version`
reports the release rather than the pseudo-version Go derives from an untagged
commit. That is what the v0.1.0 assets shipped with — built before the tag
existed, they are named `fsagen_6b5b91a_*` and report
`v0.0.0-20260927132346-6b5b91ad4367`. Each script now runs the host binary after
building and fails if it does not report the version in its own filename, which
also catches a `-X` that quietly hit nothing because the variable moved.

The version stays optional and still defaults to `git describe`, because that is
what a test build wants; the difference is that the default is stamped too, so
the filename and `--version` agree either way. The scripts also say when the
commit being built carries no tag, carries a different one, or has uncommitted
changes. `runinfo.Build` prefers the stamped version and takes the revision from
the toolchain regardless, so the commit behind a binary stays checkable against
the tag whatever the version claims. Both scripts still write byte-identical
checksums for the same version and toolchain, checked across the two.

What they build is now a release build. `-s -w` drop the symbol table and the
DWARF data, on top of the `-trimpath` that was already there, which takes the
six assets from 85 MiB to 54. Nothing diagnostic goes with them: a panic still
names its functions, files and lines, because those come from the pclntab rather
than from either section stripped — so do not put the symbols back thinking a
crash report would otherwise be unreadable. Nothing generated moves either; the
same playbook run through a stripped and an unstripped binary writes the same
287 digests. Go has no optimisation level to raise — it always optimises unless
`-gcflags all=-N -l` asks it not to — so stripping is the whole of what a
release build means here. The published checksums change with it, which is
checked across both scripts as before.

### The bulk corpus is pinned by a golden (b5ecf68)

Generator version 6 changed the bytes of the bulk `.eml`, `.mbox` and `.pdf` and
moved not one of the 135 golden files, because every shipped example is a
manifest or a playbook. Nothing recorded covered `--bulk` at all, so a change to
any of the twenty-one generators behind it could alter the largest output fsagen
writes while the whole suite stayed green. That is the one gap this pass found
that was not in the original plan, and `TestBulkGoldens` closes it.

Two corpora are pinned by fingerprint: `one-of-each` (seed 7, one directory, one
file of every kind — short enough to read, and it lists all twenty-one) and
`two-levels` (seed 7, limit 2, depth 2 — repeats a kind within a directory and
nests, which is what exercises the deterministic name-retry in `Plan`). Both are
platform-independent and live beside the dry-run goldens rather than under an OS
directory: a fingerprint records names, sizes and digests but never times, and a
bulk file's bytes come from the seed and the start time alone. Recorded on
Windows, they pass unchanged on Ubuntu 24.04/ext4.

The guard was checked rather than assumed. Changing `genMarkdown`'s heading from
`#` to `##` — one character in one of the twenty-one — fails both subtests,
names the `.md` file in each corpus, and says to bump `constant.GeneratorVersion`
rather than edit the fixture. The input hash for a corpus is the seed and shape
rather than a file, through a new `testutil.SpecHash`, so changing what is
generated re-records the golden while the same request producing different bytes
stays a hard failure.

The documented golden invariant is unchanged at **30 subtests, 0 skips** for
`TestExampleContentGoldens|TestDryRunGoldens`; the bulk goldens are 2 more
subtests on top, and the tree holds 137 files. README now says which golden
directories are platform-independent and which are not, and `docs/testing.md`
records that F-DET-1 is covered twice over: `TestBulkDeterministic` for a corpus
stable within a run, `TestBulkGoldens` for it being the recorded one.

### The golden harness sorts by path (b5ecf68)

`testutil.Fingerprint` describes a tree one line per entry and sorts them, and
every golden claim in the suite rests on that order being a property of the tree
rather than of the run. For a path containing a space it was neither. The sort
key was recovered from the finished line as its last space-delimited token, so
`Users/User1/AppData/Local/Google/Chrome/User Data/Default/History` sorted under
`Data/Default/History` — above the `Users/` directory that contains it — and two
paths whose last segments matched compared equal under a `sort.Slice` that is
not stable, leaving their order to the sort.

The key is now carried from the path the line was built from, the way
`runinfo.Sums` has always carried it in a `sumLine` field rather than parsing it
back out. It keeps the shape it had — a directory's trailing slash and a
stream's `:<stream>` suffix are part of it — so the fix reorders only the lines
it actually affected, and equal keys fall back to the whole line, which makes the
order total rather than merely stable.

Six fixtures moved: `playbook-browsing`, `playbook-comprehensive-ransomware` and
`playbook-malware-lifecycle`, under both `windows/` and `linux/`, by 3, 4 and 4
lines each — exactly the number of space-containing paths in each. Every
re-record was checked to be a permutation, the sorted set of lines hashing
identically before and after, so no digest, size or name changed anywhere and
`constant.GeneratorVersion` stays **6**. This is the harness's recording order,
not anything fsagen writes.

Re-recording meant deleting those six first, because `CheckGolden` refuses to
rewrite a golden whose input hash is unchanged even with `-update` — the guard
that makes a moved byte a hard failure rather than a fixture edit. That cost is
why this was left alone at v0.1.0, listed there as one of two known problems kept
on purpose. The other, the silent capability downgrade in `sandbox.probeVolume`,
still stands: failing the run instead could break real use on a network share,
and it cannot be tested here.

`internal/testutil` had no test of its own and now has one.
`TestFingerprintSortsByPath` builds a tree holding both halves of the flaw —
`a b/c`, which sorted after `a/b`, and `p q/same` beside `r q/same`, which
compared equal — and pins the whole order. Reverting the key to the old
last-token form fails it on both counts.

### Verified on

Windows 11 (26300) and Ubuntu 24.04/ext4 under WSL2, at `b5ecf68`: `go vet`, a
line-ending-insensitive `gofmt` check, `go mod tidy -diff` and `go test -race
./...` green on each — fourteen packages, the race detector running natively on
both — with the goldens at 30 subtests and 0 skips for
`TestExampleContentGoldens|TestDryRunGoldens`, 2 and 0 for `TestBulkGoldens`, and
`./build.sh` run end to end on the Linux host for all six targets. The earlier
commits in this release were additionally exercised on Windows Server 2025
(26100), Windows Server 2016 (14393) and Fedora 40/btrfs, where every test that
skips on one host runs and passes on another. macOS and FreeBSD are cross-compiled
by the gate and never run: there is no machine for either.

## v0.1.0 — first tagged release (2026-09-27)

The first tag on the renamed module, `github.com/aoiflux/fsagen`. Generator
version stays **5** and nothing fsagen writes changes: all 135 golden files are
byte-identical to P5's. What changed is the shape of the code, a set of bugs
that reshaping exposed, and the fact that there is now something to install.

`go install github.com/aoiflux/fsagen@latest` works, which closes CR-12 — the
last requirement with no evidence behind it. Verified against the real proxy
into an empty GOPATH: the binary reports `fsagen v0.1.0 (generator version 5)`.

### A readability and correctness pass (bcd403d)

Every function is now within two levels of nesting. The five largest bodies
broke into named phases — `BuildPE` 222 lines to 9, `compilePlaybook` 264 to 26,
`apply` 229 to 13, `generate` 220 to 75, `executeOp` 130 to 7 — and the three
switches over `op.Action` became dispatch tables with tests proving they agree
with `compile.Actions`, which nothing had checked before. `spec.Action` embeds
`spec.Operation` instead of restating all 32 of its fields, so adding a field is
one edit rather than five. One `reporter` type replaced eight copies of the same
error-positioning closure. Two dead exported vars are gone, five more symbols no
longer cross a package boundary, and the two package-level test hooks
(`capsOverride`, `afterSettle`) are injected, so those tests can run in parallel.

Reshaping the code surfaced real defects, each fixed here:

- **The extension safety net was bypassed for `ref:` targets.** `path.Ext` read
  `op.Path`, which is only populated when the operation states a `path:`, so
  `update` with `ref:` and no path saw an empty extension, matched neither the
  inferred nor the refused set, and wrote base32 filler over a `.exe`. That is
  exactly the silent wrong output the check exists to prevent. Proven fixed by
  dry-run before and after: `random_bytes:1024` became `format:pe`.
- **Attachment `Content-Type` came from the host.** `mime.TypeByExtension` reads
  `/etc/mime.types` on Unix and the registry on Windows, so `.txt`, `.zip`,
  `.docx`, `.csv` and `.eml` attachments were typed differently on different
  machines — against the reproducibility contract. Now a pinned table in the
  product, with no change to any shipped golden.
- **`model.Tree.Rename` could corrupt the tree.** It removed every moved object
  from its indexes in one loop and reinserted in a second that could fail
  part-way, leaving objects at neither path while `simulate` carried on against
  the wreckage. It now validates every collision before mutating anything.
- **`(stopped after 50 errors)` was printed when nothing had been dropped**, so
  an input with exactly 50 problems was told errors had been suppressed.
- **A PE section named `.idata` or `.rsrc` was silently overwritten** by the
  sections `BuildPE` appends and back-patches by name. `checkPe` now rejects
  the reserved names.
- **`runJobs` did not deliver the determinism its doc claimed** — the error
  returned was the lowest-numbered among the jobs that had *started*, which
  depends on scheduling. The code was fixed rather than the comment.
- **Two discarded parse errors.** `20000w` overflowed int64 nanoseconds to a
  negative duration that flowed into `baseTime.Add`; a 20-digit `delete_lines`
  passed validation as `MaxInt` because `strconv.Atoi`'s range error was
  dropped and Go returns a clamped value.
- **Archive problems were filed under the wrong YAML key**, so the line and
  column pointed at whatever chose the target rather than at `archive.members`.
- **A latent unsoundness in the Windows stream walk.** The buffer handed to
  `GetFileInformationByHandleEx` was stack-allocated and worked only by luck of
  escape analysis; adding any bounds check reproducibly broke the syscall with
  `ERROR_NOACCESS`. Fixed with `runtime.Pinner`, after which the bounds checks
  the walk was missing apply safely.
- **`pathpolicy.Source` was platform-dependent** inside a package whose doc
  promises the rules are identical everywhere: `filepath.IsAbs` made
  `Source("C:/evil.txt")` external on Windows and an error on Linux. A drive
  letter is now external on every OS, with a test for it.
- **`runinfo.writeAtomic` was not atomic** — no `Sync` before the rename, a
  fixed `.tmp` name two runs sharing a `--meta` directory would clobber, and the
  temp file left behind on failure.
- **`schema.typeToSchema` silently accepted anything it did not understand**,
  returning an empty schema that constrains nothing. It now panics, so a new
  `spec` type cannot quietly publish a broken schema.
- **`tools/gate` leaked its temp directory on every failing run**, holding up to
  eight cross-compiled binaries, because `os.Exit` skipped the deferred cleanup.

Two known problems were left alone on purpose and are documented where they
live: the sort key in `internal/testutil.pathOf` (correct only by luck for paths
with spaces; fixing it re-records 30 golden fixtures on both platforms) and the
silent capability downgrade in `sandbox.probeVolume` (failing the run instead
could break real use on network shares, and cannot be tested here).

### Release builds (6b5b91a)

`build.sh` and `build.ps1` each take no arguments and write six binaries —
Windows, Linux and macOS on amd64 and arm64 — plus a `sha256sum`-compatible
`SHA256SUMS` into `dist/`. Both produce byte-identical checksums for the same
commit and toolchain, because `-trimpath` and `CGO_ENABLED=0` make the builds
reproducible; which script runs does not matter. The version in each filename
comes from `git describe`, and the version `--version` reports comes from Go's
own VCS stamping, so neither needs a linker flag.

### Verified on

At bcd403d, the full suite on Windows 11, Windows Server 2025 (26100), Windows
Server 2016 (14393), Ubuntu 24.04 on ext4 and Fedora 40 on btrfs: 13 of 13
packages pass on each, and the golden subtests are 30 pass, 0 skip, 0 fail
everywhere. Every test that skips on one of those hosts runs and passes on
another, so between them nothing in the suite is left unexercised. The race
detector ran on Windows 11 only, since the VM binaries are cross-compiled with
`CGO_ENABLED=0` and the detector needs cgo. macOS and FreeBSD are still compiled
on every change and have never been run.

## P5: packaging, platform and documentation (51444b2)

Generator version: **5**, unchanged. Nothing fsagen writes changes in this
phase. What changes is what it can be held to: an acceptance scenario for the
consumer that prompted the audit, an index of which test closes which
finding, and documentation with the platform matrix and the limits it had
been leaving to the reader.

### An acceptance scenario for the consumer

`testdata/acceptance/invoice-lure.playbook.yaml` is a compressed stand-in
for the evidence playbook of a downstream DFIR workshop, whose audit brief
is `plan.json`. `TestConsumerAcceptance` runs it once and checks eleven
things against the one corpus, a subtest per requirement:

- **CR-1** the `--timeline` file named `.body` is a bodyfile: eleven
  pipe-separated fields per record, every path rooted at `/`.
- **CR-2** the phishing message is what the playbook wrote, to the byte:
  CRLF throughout, `net/mail` reads it, the quoted-printable body decodes
  back to the text with `${VAR:dist_host}` substituted, and the author's
  `Received:` chain is still the first thing in the file.
- **CR-3** both executables parse with `debug/pe`; the dropper keeps the
  scrubbed `timestamp: "0"` rather than the action's own time, the implant
  keeps the one it was given, each carries the overlay its `content_len`
  asked for, and the sections are the sizes the scenario named.
- **CR-4** the mark of the web holds the rendered `HostUrl` and
  `ReferrerUrl`, and the dropper's four times are still those of the create a
  minute earlier.
- **CR-5** the implant's `extra` stream has its own bodyfile record, with its
  size.
- **CR-6** exactly four objects end with a modification time before their
  creation time, in the answer key and on disk.
- **CR-7** the archive is a zip whose twenty-four members are the staged
  files in creation order, each one's CRC-32 checked by reading it, each
  one's bytes and size equal to what the answer key says was staged, each one
  dated when the scenario staged it rather than when the zip was written.
- **CR-8** all twenty-four staging files are gone from disk and recorded as
  deleted.
- **CR-9** the beacon log has a hole in its sequence numbers, not a short
  tail: 0, 1, 2, 7, 8, 9, 10, 11.
- **CR-10** two further runs give identical `SHA256SUMS` and identical
  modelled bodyfiles, and the modelled one still lists the deleted files.
- **CR-11** with named streams taken away, the run refuses before creating
  its output directory, names `[ads]` and `[motw]`, and suggests
  `--on-unsupported=skip`; with that flag it completes and records the two
  skips in schedule order.

CR-12 (`go install github.com/aoiflux/fsagen@latest`) has no test; it is the
owner's check after pushing.

Two deviations from the requirement as written, both recorded in
`docs/testing.md`. The first: the implant is called `agentd.exe`, with a
version resource naming its own vendor and `content_kind: zeros` for its
filler, where the requirement asks for `svchost.exe`. Defender's
machine-learning detection refused that write on each count on its own —
under the name `svchost.exe` even with zero filler, and under a neutral name
with the default base32 filler and a version resource claiming Microsoft —
and its verdict is not stable, since it allowed and then refused the same
bytes minutes apart. A test has to run on a stock machine, so the fixture
gives up the masquerade and keeps what CR-3 actually asks for: two PEs, one
with a scrubbed build time and one with an explicit one. Where an antivirus
does delete a generated file anyway, the test skips with that reason rather
than reporting a defect; the run itself still fails loudly, which
`TestFailedRunMarksSidecarFailed` covers. The second deviation:
`content_len` is the overlay, not the whole file, which is what it has meant
since P4.

### docs/testing.md

Every one of the 64 findings in `plan.json`, the nine the re-verification
added, and all twelve consumer requirements, each beside the test that fails
if its fix is undone. Where nothing can test a finding the row says so: the
MIT `LICENSE` either exists or it does not, `go install` is the owner's
check, and darwin and freebsd are cross-built on every change and have never
been run.

Two tests keep the index from rotting. `TestDocumentedTestsExist` walks the
tree for test declarations and fails if `README.md`, `TIMELINE_FEATURE.md` or
`docs/testing.md` names one that no longer exists — it found one already, a
P4 rename. `TestEveryFindingHasARow` fails if a finding has no row.
`CHANGELOG.md` is deliberately not checked: it records what was true when
each phase landed, including the names tests had then.

### Documentation

- **Platform support** is a section of its own now, with a matrix of what can
  be done on NTFS or ReFS, on FAT or exFAT, on Linux, and on the two
  platforms that are only ever compiled. It says where the suite has actually
  run, down to the build numbers.
- **Limits** is a section of its own, and gained the things that were
  missing: NTFS tunneling on a `rotate` and why the settle pass beats it;
  that an observed timeline is not reproducible by construction; that a
  generated PE holds no code; and the list of what fsagen does not generate
  at all (registry hives, EVTX, LNK, Prefetch, `$Recycle.Bin`, disk images).
  It also records that Defender has refused PE writes twice now, and that the
  acceptance scenario uses `content_kind: zeros` because of it.
- **Every email field** is documented, in a table: `bcc`, `reply_to`,
  `body_text`, `body_html`, and an attachment's `content`, `content_type`,
  `disposition` and `content_id` had no entry. Nor did they have a test, so
  they have one: `TestEveryDocumentedFieldIsWritten`. Documenting
  `message_id` truthfully needed a correction — the `email` action writes one
  only when the scenario gives it; it is `template: email` that draws one.
- **Dependencies**: what each of the five direct modules is for, and why the
  standard library does not cover it.
- The timestamp limits moved out of *Timestamps* into *Limits*, which leaves
  that section the rules and the verification, and `TIMELINE_FEATURE.md`
  points at the new index.

### Smaller things

- The gate runs `go mod tidy -diff`, so "every dependency is used" is
  checked rather than asserted.
- `TestExamples` now has an assertion for all fifteen examples, not thirteen:
  `manifest-bulk-simple` (seventeen PEs and sixteen messages all parse, and
  `${SEQ}` gives the five installers five different names) and
  `playbook-comprehensive-ransomware` (fifty encrypted files plus the
  twenty-five the odd-batch condition adds, nine staged documents of each
  kind, the archive and upload log covered up, the truncated recon file empty
  while its neighbour is not, and a ransom note with real line breaks).
- `TestSidecarRecords` checks that the run manifest records the Go and
  generator versions, which is what the determinism contract leans on
  (N-9).
- `examples/INVESTIGATION_WORKFLOW.md` said "MACE timestamp manipulation"
  where the playbook backdates the staging directory.

### Evidence that each test can fail

22 mutations, 22 killed, none survived. Each breaks one thing this phase
added or documented and runs the test that should notice.

| Area | Mutation | Test |
|---|---|---|
| F-DOC-1 | `Bcc` is never written | TestEveryDocumentedFieldIsWritten |
| F-DOC-1 | `Reply-To` is never written | TestEveryDocumentedFieldIsWritten |
| F-DOC-1 | an inline part gets no `Content-ID` | TestEveryDocumentedFieldIsWritten |
| F-DOC-1 | `content_type` is ignored and the filename decides | TestEveryDocumentedFieldIsWritten |
| F-DOC-1 | `disposition` is always `attachment` | TestEveryDocumentedFieldIsWritten |
| F-DOC-1 | a non-ASCII subject goes out as raw UTF-8 | TestEveryDocumentedFieldIsWritten |
| CR-2 | author headers are written after the structured ones | TestConsumerAcceptance |
| CR-1 | a `.body` name is written as CSV | TestConsumerAcceptance |
| CR-4 | writing a stream moves the base file's times | TestConsumerAcceptance |
| CR-6 | no `mtime_before_crtime` facts are derived | TestConsumerAcceptance |
| CR-7 | `base` is not stripped from a member's stored name | TestConsumerAcceptance |
| CR-7 | a member is dated when the archive was written | TestConsumerAcceptance |
| CR-8 | a deletion is recorded as a modification | TestConsumerAcceptance |
| CR-9 | `delete_lines` leaves the lines in place | TestConsumerAcceptance |
| CR-9 | `${ITER}` always renders as the first iteration | TestConsumerAcceptance |
| CR-11 | `motw` is not reported as unsupported | TestConsumerAcceptance |
| F-DOC-2 | an action `condition` never filters a batch | TestExamples |
| F-DOC-2 | `${SEQ}` is the same number for every action | TestExamples |
| N-9 | the run manifest does not record the Go version | TestSidecarRecords |
| F-PLAT-6 | docs/testing.md cites a test that was renamed | TestDocumentedTestsExist |
| F-PLAT-6 | the README cites a test that does not exist | TestDocumentedTestsExist |
| F-PLAT-6 | a finding has no row in docs/testing.md | TestEveryFindingHasARow |

The first aim of the author-header mutation moved only `Return-Path`, which
the acceptance message does not set, so it changed nothing and was re-aimed
at the whole block. One other mutation renamed a function and broke the
build rather than the behaviour; it was replaced by one that makes
`delete_lines` a no-op.

### Where it ran

Gate green on Windows 11, including the new `go mod tidy -diff` step. The
suite passes on Windows 10 (19045, NTFS): 306 tests, 4 skipped, none failed,
the skips being the three POSIX-mode tests and `mactime`, which is not
installed there. macOS and FreeBSD are cross-built and were not run, which
the README now states rather than implies.

It also passes on Linux, on Ubuntu 24.04 under WSL2 on ext4: 295 tests, 13
skipped, none failed, and every skip is a Windows-only capability (named
streams, creation and change times, the capability injection that only makes
sense from the other side, and `mactime`, which is not installed there).

That first Linux run found a defect in this phase's own work. The acceptance
subtest `CR-6_four_stomped_files` asserted the Windows outcome everywhere. A
file system that cannot be told a creation time cannot show mtime < crtime,
and fsagen does not pretend it can, so the answer key correctly named none
and the subtest correctly failed. It now checks that refusal instead on such
a platform: no stomp claimed, and `crtime` recorded as uncontrolled in the
ledger for each of the four files. Without that second half a reader could
not tell a scenario that stomps nothing from a platform that could not carry
a stomp out.

Fedora 40 then ran it on three file systems in turn, `TMPDIR` pointing at
each: tmpfs and btrfs give 296 tests, 12 skipped, none failed, and an ext4
volume made with 128-byte inodes gives 295 and 13. The one test that runs
here but not under WSL2 is `TestMactimeAccepts`, which stands aside where The
Sleuth Kit is absent and here reads the bodyfile with mactime 4.12.1, the
tool the format is written for. The one extra skip on the 128-byte-inode
volume is `TestNanoPrecisionRoundTrip`, on a volume that keeps whole
seconds — a fact taken from the root's change time, not assumed from the
file system's name.

That volume is also the only one of the three that keeps no birth time, which
is what makes both halves of `TestLinuxBtimeFromStatxOrZero` real rather than
theoretical: on tmpfs and btrfs statx reports a birth time and the timeline
has to match it, and there statx reports none and the timeline has to say
unknown instead of putting another time in its place.

## P4: artefacts forensic tools can actually parse (b44fe70)

Generator version: **5**. Every file whose extension promises a format now
holds one, so the bytes of those files change, and so do the examples that
write them. The dry-run listing changes with them (it carries each
operation's content digest).

P0 made fsagen refuse to write base32 text into a file called `.exe`. This
phase replaces most of those refusals with a generator, and keeps the refusal
where there is none.

### Typed content

- **The extension picks the format** when a `create` or `update` gives no
  content of its own: `.exe` `.dll` `.sys` `.scr` build a PE, `.zip` `.jar` a
  zip, `.png` a PNG, `.jpg` `.jpeg` a JPEG, `.mp4` an MP4 and `.docx` an
  OOXML package. `format:` says so outright, and adds `chrome_history`,
  `firefox_places` and `text`.
- **`.pdf` is still not inferred.** A PDF's dates are settled while the
  operation is compiled, before its path has been rendered, so it stays an
  explicit `format: pdf` — which is what the P0 error already suggested.
- **Still refused, with a reason and a suggestion**: `.xlsx`, `.pptx`,
  `.gif`, `.bmp`, `.mov`, `.sqlite`, `.db` (use `format: chrome_history`),
  `.eml` and `.mbox` (use `action: email`).
- **PE** (F-GEN-3): PE32 and PE32+, for amd64, i386 and arm64; console, GUI
  or native; EXE or DLL; a TimeDateStamp the scenario sets (`"0"` included,
  which is what a reproducible build writes); named sections with
  characteristics; an import table written as `dll!function`, from which
  tools compute a stable imphash; a VS_VERSIONINFO resource; and a Windows
  checksum, which `TestPEChecksumMatchesWindows` compares with what
  `imagehlp!CheckSumMappedFile` computes for the same bytes. What fsagen
  writes is a container for a parser to read: there is no code in the image
  beyond the standard DOS stub, and the entry point points into filler.
- **zip, PNG, JPEG, MP4, docx**: `archive/zip`, `image/png`, `image/jpeg`, a
  box walk and an OOXML reader each read their own back in the tests.
- **`content_len` is the size of the filler region, not of the file.** A
  structured file carries it where such a file carries a payload: the PE
  overlay, a zip member, a private PNG chunk, JPEG comment segments, the MP4
  `mdat`, and for `pdf` and `docx` the document's text. With no
  `content_len`, a structured format writes the smallest valid file.
- **`content_kind`** (F-GEN-8): `text` (the default, today's base32),
  `bytes`, `zeros`, `pattern` or `lorem`. It says what invented bytes look
  like, so a scenario can ask for something that does not compress rather
  than for text that does.

### Browser history, and the epoch it was getting wrong

`format: chrome_history` and `format: firefox_places` (F-GEN-5) take a
`history:` block of visits — url, title, time, transition, `from_visit` — and
Chrome also takes downloads. They write the tables a parser queries, with
their indexes: Chrome's `meta`, `urls`, `visits`, `downloads`,
`downloads_url_chains` and `keyword_search_terms`; Firefox's `moz_origins`,
`moz_places` (with a reversed `rev_host`) and `moz_historyvisits`.

**The epochs were wrong before**, which the audit found (F-GEN-5) and the
code itself admitted in a comment: both databases were filled with Unix
seconds. Chrome counts
microseconds from 1601-01-01 and Firefox from 1970-01-01, so every visit in
a generated Chrome profile read back as a date in 1601 — not a rounding
error but four centuries. `TestChromeWebKitEpoch` and `TestFirefoxPRTime`
now pin each engine's own epoch against a fixed scenario time. Writing the
fix turned up a second bug of the same shape: 1601 to 2024 is about 423
years, past what a `time.Duration` holds, so the first version of
`chromeTime` overflowed and returned the same number for every visit. It is
integer seconds now, and the test caught it. `TestBrowserHistoryTimestamps`,
which read the value back as Unix seconds and so asserted the bug, is gone.

Bulk mode's profiles use the names a tool looks for — `Default/History` and
`Profiles/<name>.default-release/places.sqlite` — inside an invented profile
directory, instead of a random name with a `.db` or `.sqlite` extension.

### Two new actions

- **`archive`** (F-GEN-2, CR-7) writes a zip of files the scenario has
  already created. Members come from `member_refs` (every live path under an
  id, in creation order) and then `members` (glob patterns, in path order),
  deduplicated; `base` is stripped from the stored names; `comment` sets the
  archive comment; `method` is `store` by default, because deflated bytes
  come from `compress/flate` and so hold only for the pinned toolchain.
  Members are resolved from the model before the archive object exists, so a
  pattern can never sweep the archive into itself, and each member's stored
  time is the time the scenario gave that file. A member that does not lie
  under `base` is an error: fsagen will not invent a name for it. The
  members are read through quiet handles, so archiving a corpus does not move
  its access times.
- **`edit`** (F-GEN-9, CR-9) changes a file in place: `delete_lines` (a
  1-based inclusive range), `delete_matching` (a regular expression over
  whole lines), `replace` (a regular expression with `$1` expansion and an
  optional count) and `insert_after`. The steps run in that fixed order
  whatever order they are written in, and the file's line endings and its
  missing final newline survive. A range past the end of the file is an
  error. This is how a log gets a real gap in it rather than a truncation a
  tool can see at a glance.

### Smaller things

- **`template: email` is a real message** (F-GEN-7 remainder). It was a
  hand-written imitation with LF line endings, no Message-ID and no MIME
  headers. It goes through `email.Build` now, like `action: email`, and
  `net/mail` reads it.
- **Email attachments take a `ref`** (reusing P0's ids), so a message can
  attach a file an earlier step generated without naming its path. A ref
  that names more than one live path is an error, because a message attaches
  one file at a time.
- **`${IP:10.0.0.0/8}`** (F-DOC-3) draws an address inside a block from the
  operation's stream. IPv4 blocks with room to spare leave out the network
  and broadcast addresses. Bare `${IP}` keeps its 192.168.x.y walk.
- **fsagen writes its own zip files.** `archive/zip` always emits a data
  descriptor and leaves the sizes out of the local header, which real-world
  zips mostly do not, and exact size arithmetic is needed to place
  `content_len` filler. The docx writer moved onto it as well, and gained
  the two `docProps` parts, so a document now carries the title, author and
  dates a metadata tool reports. (`gingfrederik/docx` went in P1; this is
  the rest of D-10.)
- **A PNG's zlib stream is hand-rolled** from stored blocks, so PNG bytes do
  not depend on the Go release. JPEG, deflated zip members and SQLite
  databases do; the determinism contract says which.

### Deviations from the plan

- The plan padded a zip with its **archive comment** and an SQLite file with
  **page padding**. A zip gets a filler member instead, which is where a real
  archive carries bytes, and a history database takes no `content_len` at
  all: it is as big as its contents make it, and padding a database is not a
  thing a browser does.
- There is **no `format: eml` or `format: bytes`**. `action: email` writes
  messages and `content_kind: bytes` writes uniform bytes; a second way to do
  either would be a second thing to test.
- The plan allowed `delete_lines` to take a regular expression. It is
  `delete_matching`, a field of its own, because one field that means a line
  number or a pattern depending on what it looks like is the kind of guess
  this tool is not supposed to make.
- MP4 is written by hand rather than through `go-mp4`. The plan allowed
  dropping `.mp4` if a library proved impractical; writing the boxes turned
  out to be less code than a dependency.

### API

New in `libgen`: `Filler` and the `Kind*` constants, `BuildZip`, `ZipEntry`,
`ZipFiller`, `StoredZipOverhead`, `PNG`, `JPEG`, `DefaultImageSize`, `MP4`,
`BuildPE`, `PESpec`, `PESection`, `PEVersion`, `ParseImports`, `PEMachines`,
`PESubsystems`, `PESectionFlags`, `ChromeHistory`, `FirefoxPlaces`,
`HistorySpec`, `Visit`, `Download`, `Transitions`, and `Docx`, whose
signature is now `Docx(text string, meta DocxMeta)`. New in `compile`:
`ContentKinds`, `ArchiveMethods`, `TypedFormats`, `Structured`,
`DocumentText`, `FormatBlocks`, `ParseLineRange`. New in `spec`: `DocxSpec`,
`PeSpec`, `PeSection`, `PeVersion`, `HistorySpec`, `HistoryVisit`,
`HistoryDownload`, `ArchiveSpec`, `EditSpec`, `EditReplace`, `EditInsert`,
and `Attachment.Ref`.

### Examples

Twelve of the fifteen changed, wherever a placeholder had stood in for a
real file.
`manifest-history.yaml` and `playbook-browsing.yaml` build real Chrome and
Firefox profiles (and the note claiming real databases were bulk-only is
gone); `playbook-email-and-archive.yaml` writes real messages and JPEGs and
then a real zip of both, by id; `playbook-adversary-data-theft.yaml`,
`playbook-comprehensive-ransomware.yaml` and
`playbook-insider-threat-exfil.yaml` use `action: archive`;
`playbook-log-tampering.yaml` gained an `edit` step; the dropper in
`playbook-malware-lifecycle.yaml` is a PE with imports and a version
resource; and `manifest-bulk-simple.yaml` turned 17 `.exe` placeholders into
real PEs and 16 `.eml` placeholders into `action: email`. Two `.xlsx` and one
`.pptx` keep `format: text`, because fsagen still cannot build those and says
so. `examples_test.go` reads the new artefacts back with a parser: the
dropper with `debug/pe`, the archives with `archive/zip` (comparing each
member with the file on disk), the images with `image/jpeg`, the messages
with `net/mail`, and the profiles with SQLite, checking Chrome's epoch
arithmetic against a hand-computed value.

### Documentation

README gained a *File formats* section (the format table, the `pe:` and
`history:` blocks, the `archive` and `edit` actions, and what bulk mode
writes) in place of *Supported File Types*, whose `.exe` entry said "a
256-byte DOS stub, not a loadable PE" and whose `.mp4` entry said "holds
text, not video". The determinism contract now names which bytes depend on
the toolchain. `examples/INVESTIGATION_WORKFLOW.md` had a sample timeline
with the old 4 KiB dropper in it.

### Evidence that each test can fail

45 mutations, 44 killed. Every one was run on this machine (Windows 11);
none of them needs a platform fsagen cannot reach.

Thirteen survived the first pass. Eleven were tests that proved less than
their names said, and each is now stronger: a `.rsrc` section whose data
directory pointed nowhere, so nothing that walks resources the way Explorer
does would have found the version block; a dropped PE overlay, and a filler
default that put an overlay on a file that had asked for none, neither of
which anything measured; zip local headers written without their sizes,
which is the one thing fsagen's own zip writer exists for; a JPEG comment
segment whose declared length was two bytes short; Firefox's `visit_count`;
an archive pattern that matched nothing; an attachment `ref` naming several
files; a docx whose `created` could be zero, because the test only looked
for the date `modified` carried as well; and two in `${IP:cidr}`, where
thirty-two draws from a `/8` will practically never land on the network or
broadcast address — a `/30` and a `/31`, whose every address can be
enumerated, settle it in one run.

One survivor was a mutation aimed at the wrong test: reading the checksum
field instead of skipping it changes nothing while that field is still
zero, which it is when `BuildPE` computes it. It is observable when the
checksum is recomputed over a finished image, and that is the test it now
runs against.

The last survivor is an equivalent mutation and is left alone: resolving an
archive's members after its object exists changes nothing, because the
archive's own path is excluded by name as well. The order is a second guard,
not the only one.

| Area | Mutation | Test |
|---|---|---|
| F-GEN-3 | `e_lfanew` left at zero (the bug the audit found) | TestPEHeaderFieldsEqualInputs |
| F-GEN-3 | checksum left at zero | TestPEChecksumMatchesWindows |
| F-GEN-3 | checksum reads its own field instead of skipping it | TestPEChecksumCoversTheWholeImage |
| F-GEN-3 | checksum leaves out the file length | TestPEChecksumMatchesWindows |
| F-GEN-3 | the DLL characteristic is never set | TestTypedFormatsParse |
| F-GEN-3 | the import data directory is not recorded | TestPEHeaderFieldsEqualInputs |
| F-GEN-3 | the resource data directory is not recorded | TestTypedFormatsParse |
| F-GEN-3 | `timestamp: "0"` ignored | TestTypedFormatsParse |
| F-GEN-3 | the overlay is dropped | TestTypedFormatsParse |
| F-GEN-1 | local headers omit the sizes, as archive/zip does | TestZipIsReadableWithSizesInPlace |
| F-GEN-1 | the central directory records the wrong offset | TestZipIsReadableWithSizesInPlace |
| F-GEN-2 | a member's CRC-32 is wrong | TestArchiveMembersMatchSources |
| F-GEN-1 | `StoredZipOverhead` off by one per member | TestStoredZipOverheadIsExact |
| F-GEN-1 | a duplicate member name is allowed | TestZipRefusesDuplicateAndAbsoluteNames |
| F-GEN-1 | the PNG filler chunk is dropped | TestPNGDecodesAndCarriesPadding |
| F-GEN-1 | a PNG chunk CRC leaves out the chunk type | TestPNGDecodesAndCarriesPadding |
| F-GEN-1 | IHDR claims a palette image | TestPNGDecodesAndCarriesPadding |
| F-GEN-1 | a JPEG comment length leaves out its own two bytes | TestJPEGDecodesAndCarriesPadding |
| F-GEN-4 | no media data box | TestMP4HasFtypMoovMdat |
| F-GEN-4 | time counted from 1970, not 1904 | TestMP4DurationAndDimensions |
| F-GEN-4 | duration in seconds, ignoring the timescale | TestMP4DurationAndDimensions |
| F-GEN-4 | track dimensions written as pixels, not 16.16 | TestMP4DurationAndDimensions |
| F-GEN-5 | Chrome given Unix seconds (the original bug) | TestChromeWebKitEpoch |
| F-GEN-5 | Chrome given microseconds from 1970 | TestChromeWebKitEpoch |
| F-GEN-5 | Firefox given Chrome's epoch | TestFirefoxPRTime |
| F-GEN-5 | `rev_host` not reversed | TestStandardHistorySQLReturnsVisits |
| F-GEN-5 | Chrome's transition codes used for Firefox | TestStandardHistorySQLReturnsVisits |
| F-GEN-5 | every url gets one visit, however often it was seen | TestStandardHistorySQLReturnsVisits |
| F-GEN-2 | a member outside `base` keeps its whole path | TestArchiveBaseMustCoverEveryMember |
| F-GEN-2 | a pattern that matches nothing is accepted | TestArchiveRefusesEmptyPattern |
| F-GEN-2 | members resolved after the archive exists | *survived: equivalent* |
| F-GEN-9 | line numbers read as 0-based | TestEditDeleteLines40to60 |
| F-GEN-9 | a range past the end is silently clamped | TestEditRefusesMissingLines |
| F-GEN-9 | `delete_matching` keeps the lines it matches | TestEditReplaceAndInsert |
| F-GEN-8 | every kind writes text | TestFillerKinds |
| F-GEN-8 | the operation's `content_kind` is ignored | TestContentKindShapesTheBytes |
| F-GEN-1 | the extension is never used | TestTypedExtensionInfersOrRefuses |
| F-GEN-1 | an extension fsagen cannot build is accepted | TestTypedExtensionInfersOrRefuses |
| F-GEN-1 | a format inferred even when the scenario gave content | TestTypedExtensionInfersOrRefuses |
| F-GEN-1 | a structured file takes filler it did not ask for | TestTypedFormatsParse |
| F-DOC-3 | the network and broadcast addresses are drawn | TestIPStaysInCIDR |
| F-DOC-3 | the draw can leave the block | TestIPStaysInCIDR |
| F-GEN-7 | `template: email` goes back to an LF imitation | TestMailTemplateIsRFC5322 |
| F-IN-8 | a `ref` naming several files silently takes the first | TestAttachmentRefNamingSeveralFiles |
| D-10 | a docx loses its `created` date | TestTypedFormatsParse |

## P3: timelines and ground truth (03ce79a)

Generator version: **4**. File and stream contents and the dry-run listing are
unchanged for every example (the v4 goldens equal v3's). The ledger gains
fields, the answer key is new, and the modelled timeline is a new covered
output, which is why the version moves. `testdata/golden/v1` to `v3` are
removed: no test read them.

### Timelines

- **Four times per entry, each from its own source** (F-TL-2): access,
  modification, metadata change and birth, read with `FILE_BASIC_INFO` on
  Windows, `statx` on Linux (birth only where `STATX_BTIME` is reported) and
  `lstat` on the BSDs. Before, a third column held the creation time on Windows
  and the change time elsewhere, and the bodyfile wrote it as both ctime and
  crtime. An unknown time is 0 in the bodyfile and never copied from another.
- **Every named stream is its own record** (F-TL-4), `name:stream`, with its
  size and MD5 and its file's times, as The Sleuth Kit lists them.
- **The bodyfile is The Sleuth Kit's** (F-TL-6): names with a leading `/` and
  no root entry, TSK mode strings, `0` for an MD5 not computed, real inode
  numbers (the MFT record number on NTFS) and, on Unix, UID and GID. Files
  are hashed as streams of any size; `--hash-limit N` is the explicit cap
  (the silent 100 MB cut-off is gone). A name with `|` or a line break is an
  error, not a broken line. On Windows the mode is written as TSK writes it
  for NTFS.
- **MACB groups an entry's times by instant** (F-TL-7): one line per entry
  and distinct time, with `MACB`, `M.C.`, `...B` and so on.
- **A walk error is an error** (F-TL-8), naming the path, instead of a
  silently shorter timeline; the timeline is built in full before its file is
  written. Stream digests now go through quiet handles as well.
- **`--timeline-source modelled`** (D-2, F-TL-5): the timeline the scenario
  intends, built from the model and the ledger without reading the disk. It
  lists deleted objects as `name (deleted)`, its inode column is the ledger's
  object number, and it is the same bytes on every run with the same inputs
  and capability set, in every format. `--timeline-source observed` (the
  default) is the old behaviour, read back from disk.
- **New format `jsonl`** (`.jsonl`); CSV and text rewritten for the four
  times and streams. The text formats say which source they are; the run
  manifest records the source, format and file name of the timeline, and the
  digest of a modelled one.

### Ground truth

- **`answer-key.jsonl`** in the sidecar, derived from the ledger and the
  model: every object `created`, `modified`, `renamed` (with `from`) and
  `deleted`, every `stream` written, every `stomped` (a `mace`, with the
  fields it set), and every object that ends with an `mtime_before_crtime`.
  Only a complete run has one; its digest is in the run manifest.
- **Ledger** additions: `md5_after` and stream `md5` (for timelines),
  `kind` on a delete, `stream` on `ads`/`motw`, `moved` on a rotate (the
  object moved aside), and `explicit` (the time fields an operation stated
  and that were applied).
- **API:** `manifest.ExecuteFile` returns a `Result` (ledger, model,
  capabilities) with `Timeline()` and `AnswerKey()`; `compile.Options` gains
  `SkipUnsupported`; `timeline.Generate` takes `Options`; new
  `timeline.Modelled`, `ledger.AnswerKey`; `sandbox.FS.Meta` and
  `OpenStreamQuiet`.

### Fixes to earlier phases, found by running on Linux and Windows 10

The suite had only run on the Windows 11 development machine. Run on the lab
VMs (Fedora 40 and Windows 10 22H2), it found:

- **Verify failed on volumes that keep whole seconds** (P2). On Unix the time
  resolution was assumed to be a microsecond, so on ext4 with 128-byte inodes
  (what `mkfs.ext4` picks below 512 MB) and ext3 every fraction of a second a
  scenario asked for (`subsecond_jitter`, `start: now`) failed the run. The
  resolution now comes from the output directory's change time, which only
  the kernel sets; FAT and exFAT are known by name.
- **Tests that could not run on Linux** (P2): four time tests asked for
  creation times or streams before checking the platform, and the example and
  determinism tests did not skip unsupported operations. They now check first,
  or skip what the platform cannot do and record it.
- **Linux goldens** recorded on Fedora: every example's files are
  byte-identical to Windows', less the NTFS streams.
- **Modes**: an explicit `mode` on a directory `create` now applies to that
  directory only (missing parents get `0755`), and a `rotate`'s `mode` is set
  exactly rather than narrowed by the umask. Unix metadata only.

### Checked against The Sleuth Kit

By hand, not in the suite: a scenario with a rename, a copy, a timestomp,
streams, explicit creation and change times and a deletion was generated onto
an ext4 image (Fedora 40) and an NTFS volume (Windows 10) and read with
`fls -r -m` (TSK 4.12.1). Every file and stream record of the observed
bodyfile matched `fls` in inode, mode, owner, size and all four times, except
directory sizes on NTFS (Windows reports none; TSK reads the index size). The
modelled bodyfile's times matched every live record. On NTFS, `fls` recovered
the deleted file's MFT record with the same size and four times as the
modelled `(deleted)` entry, and listed the uncontrolled `$FILE_NAME` times as
the wall-clock time of the run. `mactime` reads fsagen's bodyfile
(`TestMactimeAccepts`, run on Fedora).

### Found, documented, not changed

- **Windows Search adds a stream.** On Windows 10 it wrote an
  `OECustomProperty` stream to `.eml` files in an indexed folder within
  twenty seconds, and held it open (which failed a bulk test with a sharing
  violation). The corpus fsagen wrote is correct when the run ends; an
  observed timeline or `sha256sum -c` taken later sees the extra stream.
- **Defender flagged fsagen.** Its machine-learning detection removed a test
  binary as `Trojan:Win32/Bearfoos.B!ml` while it wrote the persistence
  artifacts of `playbook-malware-lifecycle.yaml`.
- README: generate into a folder that is neither indexed nor scanned.

### Documentation

README's timeline section, `TIMELINE_FEATURE.md`, `examples/TIMELINE_EXAMPLES.md`
and `examples/INVESTIGATION_WORKFLOW.md` rewritten. They had claimed that the
same seed gives the same timeline (true only of the modelled one now),
graceful handling of unreadable files, a 100 MB hash limit and imports into
tools nothing verified. The workflow also regenerated into the same
non-empty directory four times, which P0 refuses.

### Evidence that each test can fail

41 mutations, all killed; the Linux ones were built here and run on Fedora.
Two first survived and are recorded as such: inventing a Linux birth time
where statx reports none survived on btrfs and tmpfs, which both report one,
and was killed on an ext4 with 128-byte inodes; treating a whole-second
volume as a microsecond one survived against the examples, which use whole
seconds, and was killed by the test aimed at it.

| Finding | Mutation | Where | Test |
|---|---|---|---|
| F-TL-2 | change time read from the creation time | Windows | TestBodyfileCrtimeNotCtime |
| F-TL-2 | Linux birth time copied from the change time | Fedora btrfs | TestLinuxBtimeFromStatxOrZero |
| F-TL-2 | Linux birth time invented where statx has none | Fedora ext4 | TestLinuxBtimeFromStatxOrZero |
| F-TL-2 | crtime column filled from ctime (the old bug) | Windows | TestBodyfileGolden |
| F-TL-4 | streams left out | Windows | TestStreamsNamedAndSpaceNameWithSizes |
| F-TL-4 | a stream given its file's size | Windows | TestStreamsNamedAndSpaceNameWithSizes |
| F-TIME-4 | stream digests move the access time | Windows | TestTimelinePassKeepsAtime |
| F-TL-6 | names without the leading slash | Windows | TestBodyfileGolden, TestBodyfileStrictParserRoundTrip |
| F-TL-6 | an uncomputed MD5 written empty | Windows | TestBodyfileGolden, TestBodyfileStrictParserRoundTrip |
| F-TL-6 | directories written as files | Windows | TestBodyfileGolden |
| F-TL-6 | a `\|` in a name written into a bodyfile | Windows | TestUnsafeNameRefused |
| F-TL-7 | MACB times not grouped | Windows | TestMACBSixteenCombinations |
| F-TL-7 | unknown times get a MACB line | Windows | TestMACBSixteenCombinations |
| F-TL-8 | an unreadable file left without a digest | Windows | TestWalkErrorReported |
| F-TL-6 | hash limit ignored | Windows | TestHashLimit |
| F-TL-5 | deleted objects left out of the modelled timeline | Windows | TestModelledBodyfileMarksDeleted |
| F-TL-5 | modelled timeline claims birth times the platform cannot set | Windows | TestDefaultCrtimeRecordedUncontrolled |
| F-DET-4 | modelled timeline depends on the run | Windows | TestModelledTimelineIdenticalAcrossRuns |
| D-2 | modelled text formats labelled observed | Windows | TestFormatsGolden |
| D-2 | an observed timeline's digest recorded | Windows | TestTimelineRecorded |
| D-2 | modelled timeline accepted without a model | Windows | TestTimelineFlagErrors |
| formats | JSON crtime from the change time | Windows | TestFormatsGolden |
| formats | CSV born column from the change time | Windows | TestFormatsGolden |
| answer key | rotate names the new file as the one moved | Windows | TestAnswerKeyEntries |
| answer key | modified without a content change | Windows | TestAnswerKeyEntries |
| answer key | deleted objects never mtime_before_crtime | Windows | TestAnswerKeyEntries |
| answer key | stomp without its fields | Windows | TestAnswerKeyEntries |
| answer key | digest not in the run manifest | Windows | TestRunManifestTimeCapabilities |
| answer key | written for a failed run | Windows | TestFailedRunMarksSidecarFailed |
| ledger | MD5 not recorded | Windows | TestModelledMatchesObserved |
| ledger | explicit lists a dropped field | Windows | TestDroppedTimeFieldRecorded |
| ledger | a deleted object's kind forgotten | Windows | TestAnswerKeyEntries |
| modes | model ignores an explicit mode | Windows | TestModelledModes |
| modes | an explicit directory mode not applied exactly | Fedora | TestDirAndRotateModesAreApplied |
| modes | a rotate's mode narrowed by the umask | Fedora | TestDirAndRotateModesAreApplied |
| modes | Windows modes not written as TSK writes them | Windows | TestObservedModeAndDirSize |
| sizes | directory sizes forced to 0 | Fedora | TestObservedModeAndDirSize |
| resolution | whole-second volumes verified to the microsecond | Fedora ext4 | TestGranularityFromRootChangeTime, TestModelledMatchesObserved |
| examples | ExecuteFile ignores SkipUnsupported | Fedora | TestExampleContentGoldens |
| version | ledger bytes changed without a bump | Windows | TestExampleContentGoldens |

### Where it has run

The full suite passes on Windows 11 (the development machine, with `-race`),
Windows 10 22H2 (last-access updates on) and Fedora 40 on tmpfs, btrfs and a
whole-second ext4 without birth times. The only skips are what a platform
cannot do (streams, creation and change times on Linux; POSIX modes on
Windows; `mactime` where The Sleuth Kit is not installed). There is no macOS
or FreeBSD machine to run it on; those builds are compiled and vetted only.

## P2: timestamps that mean what the scenario says (af6356e)

Generator version: **3**. File and stream contents are unchanged for every
example (the v3 content goldens equal v2's); only a `copy` of a file with
streams gains those streams. The dry-run listing now shows each operation's
intended times, the run manifest gains time capabilities, and the new ledger
is a covered output, which is why the version moves.

### Times

- **All four times come from the scenario.** Each operation happens at a
  time T and sets the times of what it creates or changes by fixed rules,
  listed in README's new *Timestamps* section and in `compile/times.go`:
  creation makes everything T; writes set access, modification and change
  and keep creation; `mace` sets only what it names; `ads`/`motw` leave the
  file's times alone; rename keeps them and sets change; rotate keeps the
  rotated file's times; a copy is born at T with its source's mtime; a
  directory's modification and change times follow the last entry added,
  removed or renamed in it. Explicit times always win.
- **New fields `ctime` and `crtime`** (change and creation time) on create,
  update, append, truncate, mace, copy, email and ansible-vault. `mace` now
  needs at least one of the four times. On Windows they are set, with the
  access and modification times, in one `FILE_BASIC_INFO` call on a handle
  opened relative to the output root. The spike that decided the capability
  matrix: NTFS stores a change time set this way exactly
  (`TestChangeTimeSticks`); FAT does not store one.
- **Capabilities, never faked.** An explicit `crtime` or `ctime` where it
  cannot be set (Linux, macOS; `ctime` on FAT) fails pre-flight, naming the
  line and field; `--on-unsupported=skip` performs the operation without it
  and records the dropped field in the run manifest. A time the scenario
  only implies is listed as `uncontrolled` in the ledger.
- **Reference times.** A manifest operation happens at its `mtime`, else its
  `atime` (new), else `start`. One with none of them leaves its times to the
  file system; before, it did too, but nothing said so.
- **Playbooks no longer copy the scheduled time into `atime`/`mtime`.** The
  fields hold only what the author wrote. Behaviour changes that follow: a
  `mace` naming only `mtime` no longer also sets the access time (v2 set both
  to the one value), and an `ads`/`motw` keeps the file's times instead of
  stamping it with its own scheduled time (F-TIME-3). The `mace` change
  applies to manifests too. Other manifest operations that give only one of
  `atime`/`mtime` still get it for both, because that time is their T.
- **`delete`** stamps the object with its final times just before removing
  it, so what is left on disk carries scenario times. Its `atime`/`mtime`
  still set the directory it leaves; on a file at the top of the output this
  is now an error, since the output directory's own times are never set.
- **`rotate`** keeps the rotated file's times; v2 stamped both files with the
  rotate time (N-7). **`copy`** carries named streams, as the Windows
  `CopyFile` does, and keeps the source's mtime; v2 dropped the streams and
  stamped the op time (N-7).
- **Fractions of a second** are kept end to end (RFC 3339 with nanoseconds,
  100 ns on NTFS). A playbook's `subsecond_jitter: true` adds a seeded
  fraction of a second to every derived time, never to an explicit one
  (F-TIME-5).
- **Settle and verify.** After each operation fsagen stamps what it touched.
  After the last, it stamps the whole tree again, files first and then
  directories deepest first, and reads every time back. Any time that
  differs by more than the volume's resolution fails the run with a list.
  Only access times may be settled again, a few times, after a short pause:
  with last-access updates on, another process reading the new files (on
  this machine, Defender scanning a new `.bat` in a Startup folder) moves
  them. If they keep moving, the error says why.

### New

- **`ledger.jsonl`** in the sidecar: per operation, the object (a number that
  survives renames), content SHA-256 before and after, size, streams with
  their digests, intended times, uncontrolled times and the outcome
  (done, no-op, skipped). A failed run writes it up to the failing
  operation. The run manifest records its digest; the determinism harness
  compares it across runs; the example goldens pin it.
- **Run manifest capabilities:** `birth_time`, `change_time`,
  `filename_times_controlled: false` (NTFS `$FILE_NAME` times, F-TIME-6) and
  `root_times_controlled: false`. **`run-info.json`** records the host's
  `NtfsDisableLastAccessUpdate`.
- **Dry-run listing:** each line carries `times`, the intended times of the
  object after the operation, in place of the raw `atime`/`mtime` fields.
- **Reads leave access times alone** (F-TIME-4). Digests for the ledger and
  the timeline, and the timeline's directory listings, go through handles
  that suspend access-time updates on Windows (`SetFileTime` with all ones)
  and use `O_NOATIME` on Linux when the caller owns the file. The timeline
  now walks the output through the sandbox, and lists every named stream
  instead of probing three names.
- **API:** `manifest.ExecuteFile` returns the ledger; `ExecutePlaybook` is
  gone (use `ExecuteFile`). `manifest.Execute` returns the ledger;
  `Settle`, `Verify` and `SettleAndVerify` are new; `ExecContext` carries the
  capability set, so an injected set behaves as that platform would.
- **Removed dead code:** `Program.Skipped`, `model.Kind.String`,
  `sandbox.HashReader`, `FS.Lstat`, `FS.Stat`, `FS.Chtimes`.
- README: the stale sentence "Steps run in the order they are written"
  (wrong since P1) now says operations run in time order.

### Goldens

`testdata/golden/v3/` holds the dry-run listings, the Windows content
fingerprints (identical to v2's) and, new, each example's Windows ledger.
`testdata/golden/v1/` and `v2/` are no longer read by any test; removing them
is the owner's call.

### Not done here

- The timeline still writes three times per entry, with the creation time
  in the Ctime column on Windows, and its bodyfile and MACB layouts are
  unchanged: that is P3, together with the modelled timeline and the answer
  key built from this ledger.
- The Linux `O_NOATIME` path, Unix time read-back and the Unix skips of the
  creation and change time tests have been cross-compiled and vetted, not
  run. The owner's Linux/macOS pass covers them.

### Evidence that each test can fail

Every P2 test was shown to fail with its guard removed: the code was
mutated, the named tests ran and failed, and the file was restored. All 33
mutations were killed. One first survived: making a create keep an existing
file's birth time went unnoticed because no test created a file twice, so
`TestCreateSetsCreationTime` gained that case, and the F-TIME-1 mutation was
moved to the fix itself (the creation time never being set).

| Finding | Mutation | Test |
|---|---|---|
| F-TIME-2 | change time not set | TestChangeTimeSticks, TestMaceSetsFourTimes |
| F-TIME-1 | creation time never set | TestCreateSetsCreationTime |
| F-TIME-1 | create over an existing file keeps its birth | TestCreateSetsCreationTime |
| CR-6 | a stomp also moves crtime | TestAcceptanceStompCount |
| F-TIME-3 | a stream write counts as a write | TestAdsAndMotwKeepTimes |
| F-TIME-3 | entries do not touch their directory | TestDirTimesFollowLastChildEvent |
| settle | settle pass skipped | TestExamples |
| verify | verify accepts anything | TestVerifyPassMatchesModel |
| N-7 | rotated file born again | TestRotateKeepsRotatedTimes |
| N-7 | copy takes a new mtime | TestCopySemantics |
| N-7 | copy drops streams | TestCopyCarriesStreams |
| F-TIME-5 | sub-second part dropped | TestNanoPrecisionRoundTrip |
| F-TIME-5 | jitter from the clock | TestJitterDeterministicAndNeverOnExplicit |
| F-TIME-5 | jitter never applied | TestJitterDeterministicAndNeverOnExplicit |
| ledger | previous digest forgotten | TestLedgerCreateStompRenameDelete |
| ledger | claims times the platform cannot set | TestDefaultCrtimeRecordedUncontrolled |
| F-PLAT-2 | explicit crtime not checked | TestExplicitCrtimeUnsupportedPreflight, TestDroppedTimeFieldRecorded |
| delete | not stamped before removal | TestDeleteStampsBeforeRemoval |
| delete | times on the output root accepted | TestDeleteTimesAtRootRefused |
| reference time | manifest ignores atime | TestManifestReferenceTime |
| explicit | scheduled time copied into atime | TestScheduledTimeIsNotExplicit |
| mace | touches times it does not name | TestMaceLeavesUnnamedTimes |
| email | mbox born again at every message | TestEmailTimesFromDate |
| F-TIME-4 | quiet open does not suspend access times | TestOpenQuietKeepsAtime, TestReadDirQuietKeepsAtime, TestTimelinePassKeepsAtime |
| F-TIME-4 | timeline digests with a plain read | TestTimelinePassKeepsAtime |
| sandbox | a zero time written as 1601 | TestSetTimesZeroLeavesAlone |
| F-TIME-6 | `filename_times_controlled` left out | TestRunManifestTimeCapabilities |
| ledger | digest not in the run manifest | TestRunManifestTimeCapabilities |
| ledger | lost when the run fails | TestFailedRunMarksSidecarFailed |
| timeline | only well-known streams listed | TestTimelineListsEveryStream |
| settle | never retried | TestSettleRetriesOnlyForAccessTimes |
| settle | retried for any time | TestSettleRetriesOnlyForAccessTimes |
| version | dry-run changed without a new version | TestDryRunGoldens |

## P1: determinism you can state in one sentence (31b10e1)

Generator version: **2**. Output changes for every seed. Corpora made by
version 1 are reproduced with the build that made them (tag 7accc8d and
62d759c before landing this).

README's *Determinism contract* is the statement: for one generator version,
the pinned toolchain, the same seed and the same inputs, file and stream
contents, paths, the dry-run listing and `run-manifest.json` are
byte-identical, on every platform, for every operation the platform supports.

### Output bytes

- **Every random value comes from its own keyed stream** (new `prng`
  package). A stream's key comes from the seed plus what the value is for:
  - the operation's `id`, or else a hash of its YAML;
  - for playbooks, the actor, step offset, iteration and batch;
  - the field;
  - the token kind and its position among tokens of that kind in the field.

  Adding, removing or reordering an unrelated action, field or token no
  longer changes any other value. Skipping an unsupported operation changes
  nothing else, so v1's placeholder draws (`drawOnly`) are gone. ChaCha8
  (`math/rand/v2`) supplies the bits. Text, hex, UUIDs and bounded integers
  are mapped in fsagen's own code, not by math/rand helpers that may change
  between Go releases. `TestPRNGGoldenVectors` pins the scheme.
- **Nothing reads the wall clock:**
  - A manifest's `${DATE}` uses the operation's `mtime`, else the new
    top-level `start`. With neither it is an error (v1 used the current
    time).
  - Unpinned `format: pdf` dates and an email with no `date` default to the
    scheduled time in playbooks, and to `mtime`/`start` in manifests. If
    one pdf date is given, the other copies it. With no reference time
    these are errors. v1 used the current time, or left an email without a
    `Date` header and dated its mbox entry 1970.
  - Bulk mode takes `--bulk-start` (default 2021-01-01T00:00:00Z) for its
    JSON, PDF, log, mail, zip and history dates.
  - Only `start: now` reads the clock, and it marks the run
    `"reproducible": false`.
- **`content: ''` writes an empty file.** v1 wrote 1024 random characters, and
  P0 refused it. Random content is used only when an operation gives no
  content, content_file or template.
- **Repeated email, pdf and vault specs are copied per occurrence.** Each
  occurrence renders its own tokens and gets its own date. v1 rendered the
  first occurrence in place and every later one reused it.
- **Playbooks run in time order.** Operations are stable-sorted by scheduled
  time, and ties keep declaration order. Overlapping repeating steps now
  interleave; before, one step ran to completion before the next started
  (F-IN-15). `${SEQ}` still counts in declaration order. In the examples,
  `playbook-insider-threat-exfil` and `playbook-malware-lifecycle` run in a
  different order.
- **`refs` over several files draws random content per file**, keyed by path.
- **The vault salt** comes from the operation's own stream when `salt` is not
  given.
- **Bulk mode is reproducible:**
  - The plan (directories, names, per-file keys) is built in one sequential
    pass.
  - A bounded worker pool renders each file in memory and writes it through
    the output root. Every worker is waited for on success and on failure.
    The error reported comes from the first failing file in plan order.
  - SQLite databases are built in a private temporary directory with no
    journal and then copied in, so stray `-journal` files are gone.
  - `.docx` comes from fsagen's own OOXML writer: stored members in a fixed
    order. The docx library it replaces wrote its members in Go map order,
    so the same seed gave different bytes. This writer was planned for P4
    and moved here for that reason.
  - `.mp4` is still placeholder text, now written directly.
  - The 19-versus-20 goroutine count mismatch and the nil-file writes after a
    failed create are gone with the old code (F-DET-1/2, F-GEN-6).

### New

- **`SHA256SUMS`** in the sidecar directory: every file and `path:stream`,
  sorted, in `sha256sum` format. `run-manifest.json` records its digest and
  counts.
- **`run-manifest.json` is deterministic:**
  - These moved out of it: module version, VCS revision, OS, architecture and
    file system.
  - It keeps the Go version and the capability set.
  - The non-reproducible facts go to the new **`run-info.json`**: build,
    host, platform, absolute paths, start and finish times.
- **`--bulk-start`**, and a top-level **`start`** for manifests (also in the
  schema).
- **Timelines** are written in UTC, sort equal times by path, and carry no
  `Generated:` wall-clock line. They record the live file system and remain
  outside the contract.
- **Pinned toolchain:** `go.mod` has `toolchain go1.27.0`. PDF streams and PNG
  output go through compress/flate, so a different Go release may change
  their bytes; the run manifest's `go_version` says which one was used.
- **Dependencies:**
  - `glebarez/sqlite` (GORM) is replaced by the plain `database/sql` driver
    `glebarez/go-sqlite`;
  - `gingfrederik/docx` is replaced by fsagen's own writer;
  - `abema/go-mp4` is dropped: it only passed bytes through. A real container
    is P4.
- **API:** `manifest.ExecuteManifest`/`ExecutePlaybook` now take
  `compile.Options`, which carries the seed. The global generator
  (`util.Seed`, `GetRandom*`) is gone. `util.AnsibleVaultEncrypt` requires a
  salt.
- **Schema:** a new test checks that the hand-written top-level keys match
  the Go types. Without it, `start` would have gone missing from the
  manifest schema unnoticed.

### Goldens

The goldens under `testdata/golden/v2/` were recorded with the version bump. v1's
goldens under `testdata/golden/v1/` are no longer read by any test. They are
kept until the owner decides whether to remove them; the tags reproduce them.

### Deferred

Timestamps (P2), timeline fidelity (P3) and typed artefacts (P4) are
unchanged. `TIMELINE_FEATURE.md` and `examples/*.md` still describe
timelines as deterministic; P5 corrects them.

### Evidence that each test can fail

As in P0, every P1 test was shown to fail with its guard removed: the code
was mutated, the test ran and failed, and the file was restored. All 26
mutations were killed. One mutation first survived: `TestSidecarRecords`
missed a path it did not look for, so the mutation was corrected to record
the path that test checks. The token test gained an assertion so that it
catches a counter shared across token kinds.

| Finding | Mutation | Test |
|---|---|---|
| F-DET-5 | operation key includes its position (`${SEQ}`) | TestInsertingUnrelatedActionLeavesOtherFilesUnchanged |
| F-DET-5 | one draw counter shared by all token kinds | TestTokenDrawIndependentOfOtherFields |
| F-DET-5 | scheme name changed | TestPRNGGoldenVectors |
| F-DET-5 | text mapping changed | TestExampleContentGoldens |
| contract | root key ignores the seed | TestDeterminismHarness |
| F-DET-1 | bulk content keyed by wall time | TestBulkDeterministic |
| F-DET-2 | one file kind left out of the plan | TestBulkNoJournalExactCounts |
| F-DET-2 | workers not awaited | TestBulkErrorReturnedNoLeak |
| F-DET-3 | bulk JSON timestamp from the clock | TestNoWallClockInContent |
| F-DET-3 | bulk PDF dates unpinned | TestNoWallClockInContent |
| F-GEN-10 | manifest `${DATE}` falls back to now | TestManifestDateNeedsTime |
| F-DET-3 | `start: now` ignores the injected clock | TestStartNowFlagged |
| F-DET-4 | timeline in local time | TestTimelineZoneIndependent |
| F-TL-9 | equal times ordered against path | TestTimelineTieOrder |
| F-DET-4 | `Generated:` wall-clock line | TestNoWallClockInTimeline |
| F-IN-15 | playbook left in declaration order | TestPlaybookRunsInTimeOrder |
| empty content | `content: ''` treated as absent | TestEmptyContentIsEmpty, TestEmptyContentWritesEmptyFile |
| shared specs | email spec not copied per occurrence | TestRepeatedEmailRendersPerIteration |
| refs | refs targets share one key | TestRefsTargetsDrawOwnContent |
| SHA256SUMS | streams left out | TestCrossCapabilityContentEquality |
| SHA256SUMS | a file left out | TestSidecarRecords |
| run manifest | absolute input path recorded | TestSidecarRecords |
| schema | manifest `start` missing | TestSchemaRootKeysMatchSpec |
| D-10 | docx part renamed | TestDocxOpensWithParts |
| vault | missing salt accepted | TestVaultNeedsSalt |

## P0: stop silent wrong output and unsafe writes (b4a5d3e)

Generator version: **1** (unchanged bytes for valid inputs; see below).

This is the first phase of the correctness overhaul planned from the Mutant
workshop audit (`plan.json`). Its rule: every input mistake becomes an error
reported before anything is written; nothing is written or read outside its
root; timeline format and exit codes are honest.

### Output bytes

For every input that is still valid, output is byte-identical to 7accc8d.
`TestExampleContentGoldens` records names, contents and NTFS streams for all
15 shipped examples at seed 42. The v1 goldens were taken from 7accc8d's
behaviour and cross-checked against an unmodified 7accc8d binary before any
behaviour changed. Eight examples only gained `format: text` markers, and
their bytes are unchanged. The examples listed under *Examples* changed
because their inputs changed.

### Breaking: inputs that now fail

Each error names the file, line and column, the operation or step/action, and
the field.

- **Keys:**
  - unknown or duplicate keys, with the list of valid keys;
  - keys the action does not use (per-action field matrix, `compile.Fields`).
- **Values:**
  - a non-RFC 3339 time (atime, mtime, `pdf.created`/`modified`, `email.date`, `start`);
  - a negative `every`; `repeat` above 1 without `every`;
  - `repeat`/`batch_count`/`content_len` below 1;
  - `zone_id` outside 0-4; an invalid `mode`; line breaks in `host_url`/`referrer_url`.
- **Closed sets:** action names, `type`, `format`, conditions and templates.
  Action and condition names are now case-sensitive.
- **Tokens:**
  - an undefined `${VAR:x}` (was left verbatim);
  - an unknown, zero-length or unterminated token;
  - `${ACTOR}` in a manifest.
  - `$${` writes a literal `${`.
- **Template:** `template` together with `content`/`content_file` (the template
  used to win silently); an unknown template (was 256 random characters).
- **Existence:**
  - `delete` of a missing path (use `missing_ok: true`);
  - `update`/`truncate` of a missing file (use `create`);
  - `ads`/`motw` on a missing base;
  - `rename`/`copy`/`rotate` onto an existing path;
  - deleting a non-empty directory.
- **Paths:** `..` that leaves the root, absolute paths, drive letters, `:`,
  `\`, NUL, and names ending in a dot or space.
- **Portability** (waived by `--allow-nonportable`): reserved Windows device
  names, paths that collide by case or Unicode normalisation, relative paths
  over 200 characters.
- **Sources:** `content_file`, email body files and `attachments[].source_file`
  outside the YAML's directory (waived by `--allow-external-sources`);
  `source_root` must name a file already in the output.
- **Random content under a structured extension** (`.exe`, `.zip`, `.png`,
  `.jpg`, `.sqlite`, `.docx`, `.mp4`, `.eml`, ...). Use `format: text` for a
  deliberate placeholder.
- **`content: ''`** (explicitly empty). Generator version 1 writes random text
  for empty content. Until the next byte-changing version fixes that, it is
  refused rather than answered with 1024 characters of base32; `append` creates
  a missing log.
- **Playbooks** must state `start` (RFC 3339 or `now`).
- **Unsupported operations** (`ads`/`motw` where the volume has no named
  streams) fail before anything is written unless `--on-unsupported=skip`.
- **Command line:**
  - an output path that is a file;
  - a non-empty output directory without `--clean` or `--into-existing`;
  - a timeline with an unknown extension, or inside the output directory;
  - timeline-only mode on a missing directory.

### New

- **Module path** `github.com/aoiflux/fsagen`, so `go install` works once pushed.
- **References between actions:** `id`, `ref`, `refs`, `missing_ok`.
- **Flags:**
  - `--validate`, `--dry-run` (JSON lines);
  - `--clean`, `--into-existing`, `--on-unsupported`;
  - `--allow-nonportable`, `--allow-external-sources`, `--meta`;
  - `--timeline-format` (`.body` is now a bodyfile);
  - `--version`.
- **`run-manifest.json`** beside the output (`<out>.fsagen/`). Its status is
  `running` until the run ends, then `complete` or `failed` with the failing
  operation. It also records the generator version, seed, SHA-256 of every
  input, options, platform, filesystem and skipped operations. It contains no
  absolute paths or wall-clock times.
- **Exit codes:** 0 success, 1 generation failed, 2 command-line error.
  Diagnostics go to stderr.
- **Confined I/O:**
  - every manifest/playbook write goes through `os.Root`;
  - NTFS streams are opened relative to a handle on their base file
    (`NtCreateFile`), so they can only belong to a file inside the root;
  - streams are enumerated with `FileStreamInfo`.
- **Tooling:** JSON Schemas generated from the validator's own field table
  (`schemas/`, drift test), MIT `LICENSE`, `.gitattributes`, and
  `go run ./tools/gate`.
- **Platforms:** builds for darwin and freebsd (the timeline stat reader is
  split per OS).

### Examples

These now do what their comments said. Their outputs changed because their
inputs did:

- `playbook-basic`: each update rewrites the report its iteration created, and
  the photo is really deleted.
- `playbook-email-and-archive`: the originals are really deleted (`refs`).
- `playbook-insider-threat-exfil`: the final clean-up deletes every saved
  attachment (`refs`).
- `playbook-malware-lifecycle`: the dropper, its Zone.Identifier stream and
  its Run key name the same file.
- `playbook-log-tampering`, `playbook-log-rotate-and-truncate`,
  `playbook-persistence-artifacts`: log lines end in real line breaks (a
  single-quoted `'\n'` is a literal backslash-n in YAML), and no log starts
  with 1024 random characters.
- Eight examples gained `format: text` on placeholder files. Their bytes are
  unchanged; P4 replaces the placeholders with real formats.

### Known, deliberately deferred

These are unchanged in P0 because fixing them changes bytes for existing seeds.
They wait for the generator-version bump planned in P1:

- per-operation random streams;
- empty content meaning an empty file;
- bulk-mode determinism;
- repeated `email` actions re-rendering their own spec each iteration.

Timestamps (P2), timelines (P3) and typed artefacts (P4) follow the plan.
Remaining doc claims are handled in P5: TIMELINE_FEATURE.md and
examples/*.md still claim deterministic timelines.

### Evidence that each test can fail

Every P0 test was shown to fail with its guard removed. Each guarded condition
was disabled or inverted, the test was run and failed, and the file was
restored. All 34 mutations were killed:

| Finding | Mutation | Test |
|---|---|---|
| F-SEC-1 | pathpolicy stops rejecting escapes | TestPathRules |
| F-SEC-1 | sandbox writes by joined path instead of `os.Root` | TestNothingWrittenOutsideRoot |
| F-SEC-2 | `:` allowed in paths | TestPathRules |
| F-SEC-3 | output path may be a file | TestOutputIsFileRefused |
| F-SEC-5 | non-empty output accepted | TestNonEmptyRootNeedsCleanOrIntoExisting |
| F-IN-1 | unknown keys left to the decoder | TestUnknownKeyPerStruct |
| F-IN-2 | bad times accepted | TestBadTimeIsError |
| F-IN-3 | negative `every` accepted | TestDurations |
| F-IN-4 | unknown condition accepted | TestUnknownCondition |
| F-IN-5 | undefined variable left verbatim | TestUndefinedVariableIsError |
| F-IN-6 | template + content accepted | TestTemplateRules |
| F-IN-7 | delete of a missing path always a no-op | TestDeleteMissing |
| F-IN-8 | `refs` not expanded | TestRefsDeleteAllStaging |
| F-IN-9 | zone range unchecked | TestValueRules |
| F-IN-10 | stream base existence unchecked | TestPreconditions |
| F-IN-11 | update of a missing file accepted | TestUpdateMissingIsError |
| F-IN-12 | backslashes accepted | TestPathRules |
| F-IN-14 | one string field skipped by rendering | TestEveryStringFieldRenders |
| F-IN-16 | `repeat` without `every` accepted | TestRepeatWithoutEvery |
| F-TL-1 | `.body` not mapped to bodyfile | TestTimelineFormats |
| F-TL-8 | timeline inside the root accepted | TestTimelineFailures |
| F-PLAT-2 | pre-flight disabled | TestUnsupportedOpsFailBeforeAnyWrite |
| F-PLAT-3 | usage exit code 1 / runtime exit code 3 | TestNoArgsExit2Stderr, TestRuntimeErrorExit1Stderr |
| F-PLAT-8 | reserved names allowed | TestPortability |
| F-PLAT-8 | case collisions allowed | TestFoldCollision |
| F-GEN-1 | random content under `.exe` allowed | TestRandomContentWithTypedExtension |
| unconfined reads | external sources allowed | TestContentFileConfined |
| invalid mode | mode not validated | TestValueRules |
| partial tree | failed run marked complete | TestFailedRunMarksSidecarFailed |
| rename over | rename onto an existing path allowed | TestPreconditions |
| empty content | `content: ''` allowed | TestValueRules |
| skip | skipped `ads` makes no random draw | TestOnUnsupportedSkipRecordsAndKeepsOtherBytes |
| golden guard | random text drawn differently | TestExampleContentGoldens |

The mutation pass also caught a weak test: the exit-code tests compared
against the same constants the code uses. They now assert the literal codes.
