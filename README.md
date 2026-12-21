# copperlens-corpus

A corpus of real, openly licensed PCB manufacturing outputs (Gerber, Excellon,
Gerber job files) used to test copperlens
for EDA compatibility and regressions. Every board is pinned to a public
upstream commit, carries its upstream license, and has a small set of
independently derived "truth" facts.

## Layout

```
.
├── .gitattributes
├── .github/workflows/verify-corpus.yml
├── .gitignore
├── LICENSE
├── README.md
├── manifest.toml
├── boards/
│   └── <id>/          one directory per board, <id> = <eda>-<slug>
│       ├── board.zip  manufacturing outputs only
│       ├── meta.toml  provenance: upstream repo + commit, license, per-member sha256
│       ├── truth.toml independently derived facts checked against copperlens JSON
│       ├── LICENSE    upstream license text, verbatim
│       └── NOTICE     attribution / share-alike / modification notes (when required)
├── runner/
│   ├── corpus_runner.py
│   └── tests/{test_verify.py, test_run_diff.py}
└── templates/copperlens-nightly-regression.yml
```

- `manifest.toml` holds the policy enforced by `verify` (license whitelist,
  NOTICE and share-alike sets, zip limits, forbidden keywords, coverage
  targets, category -> EDA mapping), the `run` parameters (audit profile,
  repetitions, render DPI, drift threshold, timeout) and one `[[boards]]`
  entry (`id`, `eda`, `category`, `path`) per board.
- `meta.toml` records where the board came from: `source_repo`,
  `source_commit` (40 hex), `source_url` and `license_url` (both at that
  commit), `license` (SPDX id), `license_evidence`, `attribution`, the EDA
  tool and version identified from file content, the packaging mode
  (`upstream-zip` = byte copy of an upstream zip, `repacked` = deterministic
  zip made with `pack`), and a `[[files]]` table with the sha256 of every zip
  member and of its upstream original.
- `truth.toml` lists facts (`[[facts]]`: `name`, `command`, `path`, `op` =
  `eq` | `approx` | `in`, `expect`, `source`, optional `abs_tol` / `rel_tol` /
  `xfail`). Facts are derived without copperlens (Gerber job files, X2
  attributes, README dimensions, one-off parsing scripts) and `source` says how.

## License policy

The root `LICENSE` (MIT) covers only the tooling: the runner, its tests, CI
workflows, templates and documentation. Each board is distributed under its own
upstream license, recorded in `boards/<id>/meta.toml` and kept verbatim in
`boards/<id>/LICENSE`.

Allowed licenses (SPDX): MIT, BSD-2-Clause, BSD-3-Clause, 0BSD, CC0-1.0,
CC-BY-3.0, CC-BY-4.0, Apache-2.0, CERN-OHL-P-2.0, CC-BY-SA-3.0, CC-BY-SA-4.0,
CERN-OHL-S-2.0, CERN-OHL-W-2.0.

- Attribution licenses (CC-BY-3.0, CC-BY-4.0, CC-BY-SA-3.0, CC-BY-SA-4.0,
  Apache-2.0, CERN-OHL-P-2.0, CERN-OHL-S-2.0, CERN-OHL-W-2.0) require a
  `boards/<id>/NOTICE` with title, attribution, source URL at the pinned
  commit, license and license URL, and the list of modifications (or
  "Unmodified.").
- Share-alike licenses (CC-BY-SA-3.0, CC-BY-SA-4.0, CERN-OHL-S-2.0,
  CERN-OHL-W-2.0): the whole board directory is distributed under the upstream
  license, and NOTICE says so.
- The license must be verified at the pinned commit and must cover the
  manufacturing files (a hardware-specific license in a README or sub-directory
  wins over the repository license).

## PII and redaction policy

- No customer files, no closed-source manufacturing data, no examples shipped
  with EDA installers, no KiCad demo boards, no Ucamco samples, no tracespace
  boards.
- `verify` scans every zip member, the member names, the zip comment and the
  board's `meta.toml`, `truth.toml`, `LICENSE` and `NOTICE` for email
  addresses, user home directory paths, drive-letter and UNC paths and the
  `TJ.B_Owner` job attribute, and scans members and TOML files for forbidden
  keywords (Confidential, Proprietary, ITAR, EAR99, Export Controlled,
  Internal Use Only, NDA).
- Minimal redaction is allowed only in text comments (G04 comments, text
  headers, Gerber job text fields): the offending substring is replaced with
  `REDACTED`, geometry is never changed. A redacted board is `repacked`, lists
  each change in `meta.toml` `[[modifications]]` (with upstream and new
  sha256) and in `NOTICE`. Boards that need no redaction are preferred.
- Silkscreen text is geometry and cannot be scanned: every board's legend is
  rendered and reviewed by a person before it is added. Personal data in
  geometry means the board is rejected.
- Exception: copyright holders named in an upstream license text and the
  `attribution` field are license obligations and are kept as published.
  Upstream licenses that contain an email address are not accepted.

## Usage

Requires Python 3.11+ (standard library only). `run` needs a copperlens
binary, passed with `--bin` or found on `PATH`.

```
python3 runner/corpus_runner.py verify [--boards id,id] [--json]
python3 runner/corpus_runner.py run --bin <path/to/copperlens> [--boards id,id] [--out corpus-results] [--repeat N] [--timeout S]
python3 runner/corpus_runner.py diff BASE CUR [--threshold 0.15] [--out diff.md] [--fail-on-drift]
python3 runner/corpus_runner.py pack --src DIR --out board.zip [--force]
```

Every subcommand accepts `--corpus DIR` (default: the repository containing the
runner).

- `verify`: static compliance gate (no copperlens needed). Prints
  `FAIL <scope> <code>: <detail>` lines and `verify: <N> boards, <M> problems`.
- `run`: L1 = every command (`inspect`, `measure`, `audit`, `render`) exits 0
  with `ok: true` and a sane structure, and is byte-identical across
  repetitions (stdout and rendered PNG); `render` must write the PNG and report
  its sha256; `inspect` status must match the board's `expected_status`. Wall
  time and peak RSS are recorded; each command runs under a small fresh helper
  process so the runner's own memory does not leak into the RSS, and values
  within 5% of that helper's floor are marked `floor_limited`. A timeout kills
  the command's whole process group. L2 = the board's truth facts. Every
  selected `truth.toml` is checked before anything runs (problems: exit 2).
  Writes `<out>/results.json` (no absolute paths) after every board, so an
  interrupted run keeps the finished boards (`_meta.complete = false`), and
  `<out>/raw/<id>/<command>.json`.
- `diff`: L3 = Markdown comparison of two `results.json` files; metrics that
  moved more than the threshold are flagged `**DRIFT**` (wall time is
  advisory only).
- `pack`: deterministic zip (sorted members, 1980-01-01 timestamps, deflate
  level 9, mode 0644).

Exit codes: 0 = ok, 1 = problems or failures, 2 = usage or environment error.

## Adding a board

1. Pin the upstream commit first (40 hex), then prove at that commit that the
   license file and the manufacturing files exist.
2. Check the license: whitelisted, covers the manufacturing files, no email
   address in the license text. Keep the text verbatim as `LICENSE`; add
   `NOTICE` when the license requires it.
3. Take manufacturing outputs only (Gerber, Excellon, Gerber job). Never
   regenerate Gerbers from design files. Use the upstream zip unchanged when it
   only contains manufacturing outputs, otherwise stage the files and run
   `pack`.
4. Identify the EDA tool and version from file content
   (`%TF.GenerationSoftware`, G04 headers, Excellon header comments), not from
   the repository description.
5. Write `meta.toml` and at least 3 independently derived truth facts.
6. Render the legend layers and review them for personal data.
7. Add the `[[boards]]` entry and run
   `python3 runner/corpus_runner.py verify --boards <id>`; it must report 0
   problems.
8. Never add KiCad demos, Ucamco samples, tracespace boards, customer files or
   EDA installer examples, and take at most one board per upstream repository.

## Coverage

Each category (`kicad`, `eagle`, `altium`, `easyeda-legacy`) needs at least 3
boards and the corpus at least 12; `verify` fails otherwise. The `altium`
category also accepts CircuitMaker and Protel output; `easyeda-legacy` accepts
EasyEDA and other tools (DipTrace, Allegro, OrCAD, Siemens, DesignSpark).

## Nightly regression

`templates/copperlens-nightly-regression.yml` is meant to be copied into the
copperlens repository as `.github/workflows/copperlens-nightly-regression.yml`
(keep the file name: the baseline lookup depends on it). It builds copperlens
in release mode, checks out this corpus, runs `run`, downloads the
`corpus-results` artifact of the latest earlier run with a complete
`results.json` as the baseline (whatever that run's conclusion, so known L1
failures do not stop the diff), writes the `diff` to the job summary and
uploads the new `corpus-results`, also when the run fails or times out. Its
step timeouts assume `run.timeout_s = 60`; raise them together when boards are
added.

## Boards

| id | category | eda | eda_version | license | source |
|---|---|---|---|---|---|
| altium-arduino-simplefoc-powershield | altium | altium | 18.0.7 | MIT | https://github.com/simplefoc/Arduino-SimpleFOC-PowerShield/tree/54bfe5be802040bc11d9c4d433e4b78ea358059a/Gerber |
| altium-fpd-linkiii-raspberry-hw | altium | altium | 20.1.12 | MIT | https://github.com/InES-HPMM/FPD-LinkIII_Raspberry_HW/tree/ad1290789d75610de8e16953e364a523a6244d1a/fpdlink2raspi/GerberX2 |
| altium-vision-fpga-som | altium | altium | 20.1.11 | MIT | https://github.com/tinyvision-ai-inc/Vision-FPGA-SoM/tree/ee1e6c09a1f62fd085cf7f10991de4372d3b0d2a/SoM/Boards/som/v3/Output%20Files |
| eagle-gyw-555-timer | eagle | eagle | 9.0.0 | MIT | https://github.com/GanzYouthWorkshop/GYW-Electro-Curriculum/tree/bf388911916acfbd988aefcdc4d9a512d7956835/modules/02.%20Id%C5%91z%C3%ADt%C5%91%20modul/outputs |
| eagle-tiny-tdr | eagle | eagle | 9.2.2 | MIT | https://github.com/tedyapo/tiny-tdr/tree/bc82f027367c27662082f04307507c1eb50562c1/gerbers |
| eagle-usb64-breakout | eagle | eagle | 9.6.2 | MIT | https://github.com/Ryzee119/usb64/tree/02b63b4833374e6e246771bf3f91b3cf1b35871b/.kitspace |
| easyeda-dagor-brushless-controller | easyeda-legacy | easyeda | 6.5.42 | MIT | https://github.com/byDagor/Dagor-Brushless-Controller/tree/7ed3c2f8b59181543c62872d1792d43e3d374eac/HW/Dagor%20Controler%20Alpha/2.7/Gerber |
| easyeda-hystepper | easyeda-legacy | easyeda | Pro 2.1.35 | Apache-2.0 | https://github.com/m24h/hyStepper/tree/ff2fd66444f30e20eb8bf87c3be3e7807825f22e/circuit/Gerber |
| easyeda-picow-copter | easyeda-legacy | easyeda | 6.5.23 | MIT | https://github.com/anish-natekar/PicoW_Copter/tree/61f158cb834de13f8db9d29ea3db3497b5c901f3/Hardware/PCB_Gerber_PicoW_Copter |
| kicad-allpixel-mini | kicad | kicad | 4.0.4 | MIT | https://github.com/ManiacalLabs/AllPixel/tree/20bef16a42ae6cde7445153fe22a3c419e95f3a8/PCB/AllPixelMini/PCB/gerber |
| kicad-simplebus2-buzzer | kicad | kicad | 6.0.2 | CC0-1.0 | https://github.com/plusvic/simplebus2-intercom/tree/d3a0fd15acb94dc279f4a11ddfe211b590f1c61a/buzzer/pcb |
| kicad-tv070wxm-hat | kicad | kicad | 9.0.9 | CC0-1.0 | https://github.com/ScandentLLC/tv070wxm-hat/tree/2299914500a9d1bdfc43bdbb44e0e76727f3ea3b/gerbers |
