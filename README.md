# copperlens-corpus

A corpus of real, openly licensed PCB manufacturing outputs (Gerber, Excellon,
Gerber job files) plus independently derived, tool-independent "truth" facts
(standard answers) for every board. It also holds version pairs: two published
versions of one design with the standard answers for their differences. Every
board and version pair is pinned to public upstream commits and carries its
upstream license.

This repository only holds the data and its static compliance check
(`verify`). Running copperlens against the corpus, regression comparison and
performance measurement live in the copperlens repository.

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
│       ├── truth.toml independently derived facts (standard answers)
│       ├── LICENSE    upstream license text, verbatim
│       └── NOTICE     attribution / share-alike / modification notes (when required)
├── pairs/
│   └── <id>/          one directory per version pair, <id> = <eda>-<slug>
│       ├── old.zip    manufacturing outputs of the old version
│       ├── new.zip    manufacturing outputs of the new version
│       ├── meta.toml  provenance of both versions
│       ├── truth.toml independently derived difference facts (old -> new)
│       ├── LICENSE    upstream license text, verbatim
│       └── NOTICE     as for boards (when required)
└── runner/
    ├── corpus_runner.py
    └── tests/test_verify.py
```

- `manifest.toml` holds the policy enforced by `verify` (license whitelist,
  NOTICE and share-alike sets, zip limits, forbidden keywords, coverage
  targets, category -> EDA mapping), the fact vocabulary (one
  `[facts.<name>]` table per fact name with `unit` (`count`, `nm` or `um2`) and
  `description`) and one
  `[[boards]]` entry (`id`, `eda`, `category`, `path`) per board. Version pairs
  have their own vocabulary (`[pair_facts.<name>]`, same keys) and one
  `[[pairs]]` entry (`id`, `eda`, `path`) per pair; both are optional.
- `meta.toml` records where the board came from: `source_repo`,
  `source_commit` (40 hex), `source_url` and `license_url` (both at that
  commit), `license` (SPDX id), `license_evidence`, `attribution`, the EDA
  tool and version identified from file content, the packaging mode
  (`upstream-zip` = byte copy of an upstream zip, `repacked` = deterministic
  zip made with `pack`), and a `[[files]]` table with the sha256 of every zip
  member and of its upstream original.
- `truth.toml` has `schema_version = 2`, `board` and a list of facts
  (`[[facts]]`: `name`, `expect`, `source`, optional `abs_tol` / `rel_tol`).
  `name` must be defined in `manifest.toml` `[facts]`. `expect`, `abs_tol`
  and `rel_tol` are finite numbers (booleans, strings, nan and inf are
  rejected; tolerances are non-negative). A `count` fact has an integer
  `expect`; an `nm` or `um2` fact has a number. Without a tolerance a fact is exact:
  `expect` is an integer and a value matches when `actual == expect`. With
  `abs_tol` and/or `rel_tol` a value matches when
  `|actual - expect| <= max(abs_tol, rel_tol * |expect|)` (a missing tolerance
  counts as 0). Consumers (the copperlens regression suite) implement this
  comparison. Facts are derived without copperlens (Gerber job files, X2
  attributes, README dimensions, one-off parsing scripts); `source` says how
  and must not cite copperlens.
- `total_hits` is the number of drilled holes: Excellon repeat codes (`R<n>`)
  are expanded, so it can be larger than the number of coordinate lines. G85
  slots and routed segments do not count.
- Copper area, minimum spacing and minimum line width are recorded per copper
  layer (`_top`, `_bottom`, `_inner1`, `_inner2`, ...), the minimum annular ring
  once per board. The exact definitions are the descriptions in `manifest.toml`.
  They are purely geometric and are not design-rule values. A measure fact is
  written only where independent methods agree and the definition has one clear
  answer; a missing fact means "no answer", not zero. The reason can stand in a
  `# no answer: <fact name>: <reason>` comment at the end of `truth.toml`.
- A pair's `meta.toml` has the shared keys (`schema_version = 1`, `id`, `title`,
  `eda`, `source_repo`, `license`, `license_evidence`, `attribution`,
  `retrieved`, optional `notes`) and one table per version, `[old]` and `[new]`,
  each with `eda_version`, `eda_version_source`, `source_commit`, `source_url`,
  `license_url`, `packaging`, `upstream_sha256`, `zip_sha256` and a
  `[[old.files]]` / `[[new.files]]` table (optional `modifications`), with the
  same meaning as for boards.
- A pair's `truth.toml` has `schema_version = 1`, `pair` and `[[facts]]` with the
  same keys and comparison rule as for boards; `name` must be defined in
  `[pair_facts]`. The facts describe the change from old to new at zero offset
  in file coordinates; a quantity that does not change is an exact 0.

## License policy

The root `LICENSE` (MIT) covers only the tooling: the runner, its tests, CI
workflows and documentation. Each board is distributed under its own
upstream license, recorded in `boards/<id>/meta.toml` and kept verbatim in
`boards/<id>/LICENSE`. Everything in this section applies to `pairs/<id>/` in
the same way; a pair's NOTICE names both commits.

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
  board's or pair's `meta.toml`, `truth.toml`, `LICENSE` and `NOTICE` for email
  addresses, user home directory paths, drive-letter and UNC paths and the
  `TJ.B_Owner` job attribute, and scans members and TOML files for forbidden
  keywords (Confidential, Proprietary, ITAR, EAR99, Export Controlled,
  Internal Use Only, NDA).
- Minimal redaction is allowed only in text comments (G04 comments, text
  headers, Gerber job text fields): the offending substring is replaced with
  `REDACTED`, geometry is never changed. A redacted board is `repacked`, lists
  each change in `meta.toml` `[[modifications]]` (with upstream and new
  sha256) and in `NOTICE`. Boards that need no redaction are preferred.
- Text drawn in geometry cannot be scanned: every graphic layer of a board
  (legend, copper including the inner layers, solder mask, paste, outline) is
  rendered and reviewed by a person before it is added. Small letters in
  copper do not show in an overview of the whole board, so copper is reviewed
  at about 40 px/mm. Personal data in geometry means the board is rejected.
  The same holds for both versions of a pair.
- Exception: copyright holders named in an upstream license text and the
  `attribution` field are license obligations and are kept as published.
  Upstream licenses that contain an email address are not accepted.
- Known exception: the legend of `boards/eagle-tiny-tdr` shows the author's
  surname and a year, which match the copyright holder in its MIT license. It is
  kept because it is already in the corpus; a new board with such a legend is
  rejected.

## Usage

Requires Python 3.11+ (standard library only).

```
python3 runner/corpus_runner.py verify [--boards id,id] [--json]
python3 runner/corpus_runner.py pack --src DIR --out board.zip [--force]
```

Every subcommand accepts `--corpus DIR` (default: the repository containing the
runner).

- `verify`: static compliance gate (no copperlens needed). Checks the manifest
  policy and fact vocabulary (PII in `manifest.toml`, keywords in fact
  descriptions), every board's and pair's layout, license, provenance, zip
  safety, PII and keywords, and every `truth.toml` against the schema and the
  `[facts]` or `[pair_facts]` vocabulary. Prints `FAIL <scope> <code>: <detail>`
  lines, `pairs: <P> checked` when there are pairs, and
  `verify: <N> boards, <M> problems`. `--boards` checks only the listed boards
  and skips the pairs, the 1:1 match between `[[boards]]` and `boards/`, and the
  coverage targets.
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
   only contains manufacturing outputs, otherwise stage the files (the
   git-ignored `.corpus-work/` is the scratch area) and run `pack`.
4. Identify the EDA tool and version from file content
   (`%TF.GenerationSoftware`, G04 headers, Excellon header comments), not from
   the repository description.
5. Write `meta.toml` and at least 3 independently derived truth facts whose
   names are defined in `manifest.toml` `[facts]` (add a `[facts.<name>]`
   entry with `unit` `count`, `nm` or `um2` and `description` for a new kind of
   fact).
6. Render all graphic layers (legend, copper including the inner layers,
   solder mask, paste, outline) and review them for personal data.
7. Add the `[[boards]]` entry and run
   `python3 runner/corpus_runner.py verify --boards <id>`, then once more
   without `--boards` (only the complete run notices a missing `[[boards]]`
   entry); both must report 0 problems.
8. Never add KiCad demos, Ucamco samples, tracespace boards, customer files or
   EDA installer examples, and take at most three entries per upstream
   repository, only when they differ clearly (for example in layer count, size,
   density or EDA version). One board is one entry; one version pair is also one
   entry, although it holds two zips.

## Adding a version pair

The rules for boards apply to both versions, with these differences:

1. Both versions come from the same upstream repository, as two commits or as two
   directories of one commit, and the same license text covers both.
2. Keep the same kinds of files on both sides. Leave out a drill file that only
   repeats hits of another one, and say so in `notes`.
3. Pack each version separately:
   `pack --src DIR --out pairs/<id>/old.zip` and `.../new.zip`.
4. Derive the difference facts from the two final zips with two independent
   methods and use only names defined in `manifest.toml` `[pair_facts]`.
5. Add the `[[pairs]]` entry and run `python3 runner/corpus_runner.py verify`
   without `--boards`; it must report 0 problems.

## Coverage

Each category (`kicad`, `eagle`, `altium`, `easyeda-legacy`) needs at least 3
boards and the corpus at least 12; `verify` fails otherwise. The `altium`
category also accepts CircuitMaker and Protel output; `easyeda-legacy` accepts
EasyEDA and other tools (DipTrace, Allegro, OrCAD, Siemens, DesignSpark).
Version pairs do not count towards coverage.

The 40 boards include 11 with 8 or more copper layers (up to 14:
`allegro-beagley-ai`), sizes up to 241.3 x 255 mm (`kicad-zupsc-carrier`) and
up to 7830 holes on 96.5 x 60.7 mm (`allegro-beaglev-ahead`). KiCad 5, 7 and 8
(`kicad-esp32-poe-l1`, `kicad-pslab`, `kicad-tef668x`), Allegro
(`allegro-beagleplay`) and DipTrace (`diptrace-tsunami`) are covered. No
suitable board has been found yet for OrCAD, Protel and the older Eagle X1
output (`.gpi` and `.dri` files).

## Boards

| id | category | eda | eda_version | license | source |
|---|---|---|---|---|---|
| allegro-beagleplay | easyeda-legacy | allegro | 17.4-S032 | CC-BY-4.0 | https://github.com/beagleboard/beagleplay/tree/7a59a98ae27dc4fd9e2bd8975ff90cdb44a366ea/MFG/gerber_beagleplayv022_230215 |
| allegro-beaglev-ahead | easyeda-legacy | allegro | 17.4-S035 | CC-BY-4.0 | https://github.com/beagleboard/beaglev-ahead/tree/6b56e2d69485c375c5912eaa2791f79f1d089c07/design/gerber |
| allegro-beaglev-fire | easyeda-legacy | allegro | 17.4-S031 | CC-BY-4.0 | https://github.com/beagleboard/beaglev-fire/tree/cdbd4b6892cebc5eab2d73c5a098b73aa0c2612c/design/gerbers |
| allegro-beagley-ai | easyeda-legacy | allegro | 17.4-S035 | CC-BY-4.0 | https://github.com/beagleboard/beagley-ai/tree/d1c9f8b76c17c0b629341b79bd4286dbeebb1e3e/design/BeagleY-AI_Rev%20A_Gerber_240426 |
| allegro-cm4-sata | easyeda-legacy | allegro | 16.6-2015-S066 | CERN-OHL-P-2.0 | https://github.com/wiretrustee/cm4-sata-board/tree/4c9fe39819d4038794676bd679268b621a6decd4/design-files/CM4_SATAX4_V11-GERBER |
| allegro-netduino3 | easyeda-legacy | allegro | 16.6-2015-S069 | Apache-2.0 | https://github.com/WildernessLabs/Netduino_Hardware/tree/5afbe3b604c1019f8f1997793d1d6a91e7da6a64/N3/Netduino3_16Dec16_0800_FAB |
| allegro-quad-vio | easyeda-legacy | allegro | 17.2-S082 | MIT | https://github.com/Yu-Robotics/quad-visual-inertial-hardware/tree/676fa47ec807a945459dda24b1627d26edb28eac/gerber |
| altium-arduino-simplefoc-powershield | altium | altium | 18.0.7 | MIT | https://github.com/simplefoc/Arduino-SimpleFOC-PowerShield/tree/54bfe5be802040bc11d9c4d433e4b78ea358059a/Gerber |
| altium-fpd-linkiii-raspberry-hw | altium | altium | 20.1.12 | MIT | https://github.com/InES-HPMM/FPD-LinkIII_Raspberry_HW/tree/ad1290789d75610de8e16953e364a523a6244d1a/fpdlink2raspi/GerberX2 |
| altium-oak-dm3370 | altium | altium | 23.5.1 | MIT | https://github.com/luxonis/oak-hardware/tree/0df22b26389f14305365ea69a5eaf1f9565bb56a/DM3370_RAE/Docs/Fabrication%20Outputs |
| altium-vision-fpga-som | altium | altium | 20.1.11 | MIT | https://github.com/tinyvision-ai-inc/Vision-FPGA-SoM/tree/ee1e6c09a1f62fd085cf7f10991de4372d3b0d2a/SoM/Boards/som/v3/Output%20Files |
| circuitmaker-helium-h2st | altium | circuitmaker | 2.2.1 | MIT | https://github.com/hobbyiot/HELIUM-SENSORS/tree/46dcef6fa05b7084d3ff5228e6ab8f56357030d6/H2ST-Dev%20V1.0/HW/GERBER |
| designspark-opet | easyeda-legacy | designspark | 11.0 Build 5877 | CERN-OHL-P-2.0 | https://github.com/NatLabRockies/opet-hardware/tree/7523b2b96a57109c2c694d3a35bebe4ede9908fb/OPET_Manufacture_Files/OPET%20-%20Gerber |
| designspark-that-base | easyeda-legacy | designspark | 9.0 Build 5138 | BSD-3-Clause | https://github.com/anabrid/the-analog-thing/tree/5f59803830f023a0f1f42d80f2eb7c2572c519ff/ANATHING_OSH/ANATHING-BASE_OSH_V12_production |
| diptrace-famicom-dumper2 | easyeda-legacy | diptrace | 3.1.0.1 | MIT | https://github.com/ClusterM/famicom-dumper/tree/28308c4024d2534e5a32590b199f22c2effbc12e/board2 |
| diptrace-sandbox-fxcore | easyeda-legacy | diptrace | 5.2.0.4 | MIT | https://github.com/DisasterAreaDesigns/Sandbox-FXCore/tree/60e6b85eeaf2e7b0592dd1a918918d66ded39ab0/SandboxFX_dev/GERBERs/Main |
| diptrace-tsunami | easyeda-legacy | diptrace | 2.4.0.2 | BSD-3-Clause | https://github.com/arachnidlabs/tsunami/tree/88cf20724853c5085beef4f416d4a22318738df3/schematics |
| eagle-gyw-555-timer | eagle | eagle | 9.0.0 | MIT | https://github.com/GanzYouthWorkshop/GYW-Electro-Curriculum/tree/bf388911916acfbd988aefcdc4d9a512d7956835/modules/02.%20Id%C5%91z%C3%ADt%C5%91%20modul/outputs |
| eagle-tiny-tdr | eagle | eagle | 9.2.2 | MIT | https://github.com/tedyapo/tiny-tdr/tree/bc82f027367c27662082f04307507c1eb50562c1/gerbers |
| eagle-usb64-breakout | eagle | eagle | 9.6.2 | MIT | https://github.com/Ryzee119/usb64/tree/02b63b4833374e6e246771bf3f91b3cf1b35871b/.kitspace |
| easyeda-dagor-brushless-controller | easyeda-legacy | easyeda | 6.5.42 | MIT | https://github.com/byDagor/Dagor-Brushless-Controller/tree/7ed3c2f8b59181543c62872d1792d43e3d374eac/HW/Dagor%20Controler%20Alpha/2.7/Gerber |
| easyeda-hystepper | easyeda-legacy | easyeda | Pro 2.1.35 | Apache-2.0 | https://github.com/m24h/hyStepper/tree/ff2fd66444f30e20eb8bf87c3be3e7807825f22e/circuit/Gerber |
| easyeda-picow-copter | easyeda-legacy | easyeda | 6.5.23 | MIT | https://github.com/anish-natekar/PicoW_Copter/tree/61f158cb834de13f8db9d29ea3db3497b5c901f3/Hardware/PCB_Gerber_PicoW_Copter |
| kicad-allpixel-mini | kicad | kicad | 4.0.4 | MIT | https://github.com/ManiacalLabs/AllPixel/tree/20bef16a42ae6cde7445153fe22a3c419e95f3a8/PCB/AllPixelMini/PCB/gerber |
| kicad-aura-fpga | kicad | kicad | 10.0.1 | MIT | https://github.com/alexander-armitage/AURA-FPGA/tree/e04116702dcba45793ce8cb1eac29ebdd6aa4b24/FPGA_AURA/Production/FPGA_AURA_Gerber |
| kicad-esp32-poe-l1 | kicad | kicad | 5.1.6 | Apache-2.0 | https://github.com/OLIMEX/ESP32-POE/tree/a48aefca610ede3c000a1c92d3aa2effb6c1650e/HARDWARE/ESP32-PoE-hardware-revision-L1/Gerbers |
| kicad-exace | kicad | kicad | 9.0.1 | CC-BY-4.0 | https://github.com/cdg66/ExAce/tree/694921502d0de9ea7316f1224f8f6d523915ce15/Outputs/Fabrication/01-Gerber/Gerber |
| kicad-g4-arena-v10 | kicad | kicad | 8.0.6 | CC-BY-4.0 | https://github.com/floesche/LED-Display_G4_Hardware_Arena/tree/9196385da2cc87389614be75cd3fce7fc34666b1/arena_12-12/arena_12-12_v10_teensy/production/version_0p1_r1/gerber |
| kicad-omodri-ecatexbrd | kicad | kicad | 5.1.6 | BSD-3-Clause | https://github.com/open-dynamic-robot-initiative/open-motor-driver-initiative/tree/7c935402ec492b8c63faf8e48f80b26c8638fe5e/hardware/EcatExBrd/Gerber |
| kicad-omodri-udriver3 | kicad | kicad | 8.0.7 | BSD-3-Clause | https://github.com/open-dynamic-robot-initiative/open-motor-driver-initiative/tree/7c935402ec492b8c63faf8e48f80b26c8638fe5e/hardware/udriver3/Fab/gerber |
| kicad-pslab | kicad | kicad | 7.0.6 | Apache-2.0 | https://github.com/fossasia/pslab-hardware/tree/c9d668747cf6cb6dd6fb204b8ea2e61044dfdfcc/output/Gerber |
| kicad-simplebus2-buzzer | kicad | kicad | 6.0.2 | CC0-1.0 | https://github.com/plusvic/simplebus2-intercom/tree/d3a0fd15acb94dc279f4a11ddfe211b590f1c61a/buzzer/pcb |
| kicad-ssl-control | kicad | kicad | 8.0.7 | MIT | https://github.com/SSL-A-Team/electrical/tree/f366dbff76ff4fb5cfbae923f4c18fe846e4f497/robot/control/v3.0/control/jlcpcb/gerber |
| kicad-tef668x | kicad | kicad | 8.0.4 | CERN-OHL-W-2.0 | https://github.com/FMDX-org/tef668x-headless-usb-tuner/tree/d2341573968ae8b2638f9ec46c055f3c74108e0e/Gerbers |
| kicad-tv070wxm-hat | kicad | kicad | 9.0.9 | CC0-1.0 | https://github.com/ScandentLLC/tv070wxm-hat/tree/2299914500a9d1bdfc43bdbb44e0e76727f3ea3b/gerbers |
| kicad-zupsc-carrier | kicad | kicad | 9.0.4 | BSD-3-Clause | https://github.com/NSLS2/zupsc-hw/tree/eda9cfab67a27a20f0156d58db4af569fee7d7d5/carrier/revA/fab |
| kicad-zupsc-daughter | kicad | kicad | 9.0.9 | BSD-3-Clause | https://github.com/NSLS2/zupsc-hw/tree/eda9cfab67a27a20f0156d58db4af569fee7d7d5/daughter/rev2/fab |
| kicad-zynq-som | kicad | kicad | 9.0.0 | CERN-OHL-S-2.0 | https://github.com/pinguz97/Zynq-SoM/tree/ad96951a225fbf9f263b555ef070a536b09ff710/manufacturing/fabrication/Gerbers |
| kicad-zynqpcb | kicad | kicad | 5.0.1-rc2 | MIT | https://github.com/juliancoy/zynqPCB/tree/5cb7c703f831d22c567289728a168692498f59f9/output |
| siemens-esp-moonlight | easyeda-legacy | siemens | PADS 9.5 | Apache-2.0 | https://github.com/espressif/esp-moonlight/tree/4359aa91b0053ab56cfa7ff80237491985b15b09/hardware/ESP-Moonlight_V2.0_N_XX_20200421_V0.3/03_Gerber/Main%20Board |

## Version pairs

| id | eda | eda_version (old -> new) | license | old | new |
|---|---|---|---|---|---|
| altium-as5600-sensor | altium | 20.1.12 -> 22.11.1 | MIT | https://github.com/S-LABc/AMS-AS5600-AS5601-Sensors-Board/tree/f77d72c10956438d6455e2f65d074b35bf0df9d0/AS5600_AS5601/Project%20Outputs%20for%20AS5600_AS5601 | https://github.com/S-LABc/AMS-AS5600-AS5601-Sensors-Board/tree/3ec4d504d92eeb0f5a8a1ebe03cfb73d125a1454/AS5600_AS5601/Project%20Outputs%20for%20AS5600_AS5601 |
| easyeda-picoled | easyeda | Pro 2.2.38.8 -> Pro 2.2.39.2 | Apache-2.0 | https://github.com/kaydensigh/PicoLED/tree/f68812e349e09f700bb77cbee93b3032a7a2d54a/export/Gerber | https://github.com/kaydensigh/PicoLED/tree/d9a1b98ec9c513afb24e9f2f907cc29b3e359794/export/Gerber |
| kicad-kvm-opto-harness | kicad | 7.0.11 | CERN-OHL-P-2.0 | https://github.com/IMUR/kvm-opto-harness/tree/575cc088026a4ef026e24f1124eed01e5b4097ec/rev1/fab | https://github.com/IMUR/kvm-opto-harness/tree/575cc088026a4ef026e24f1124eed01e5b4097ec/rev2/fab |
