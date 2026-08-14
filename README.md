# General-Cypat

This Github repository will be used to prepare for the 2026-2027 CyberPatriot Season.

It's primary purpose to store scripts for the competition, assist in cordination, and serve as a measure of progress.

More information can be found in the [Google Drive](https://drive.google.com/drive/folders/1tOk6hBJIUqcAqBflF27M6MmtT-h0FCvT?usp=sharing)

Communication over Discord is preferred, but GitHub and Google Docs are alternative methods
of communication. In the Google docs there are plenty of resources present.

## Development Environment

The tooling used to develop and lint this repository. You can install it manually
with your system package manager, or get everything pinned via the
[Nix flake](flake.nix).

### Manual install (no Nix required)

- Shell tooling (`.sh` scripts and the git hook):
  - Debian/Ubuntu: `sudo apt install shellcheck shfmt ripgrep`
  - macOS: `brew install shellcheck shfmt ripgrep`
- Windows scripts (`.ps1`), optional:
  - Install [PowerShell](https://aka.ms/install-powershell) (macOS: `brew install --cask powershell`)
  - Then install the analyzer from PowerShell:
    `Install-Module -Name PSScriptAnalyzer -Scope CurrentUser`
- Markdown docs, optional: `markdownlint-cli`
  (`npm install -g markdownlint-cli` or `brew install markdownlint-cli`)

The git hook itself only requires `bash`, which every Linux/macOS system has;
`shellcheck` is needed only if you want its findings enforced (`--strict`).

### Nix (reproducible)

With [Nix](https://nixos.org/download) installed, enter the environment with:

`nix develop`

This provides all of the above (plus `nixpkgs-fmt` for formatting `flake.nix`)
with pinned versions and no system package changes.

### Linting

`./hooks/lint.sh`          checks all tracked shell scripts
`./hooks/lint.sh --staged` checks only staged files
`./hooks/lint.sh --strict` also enforces shellcheck findings
`./hooks/lint.sh --fix`    auto-fixes whitespace issues

### Pre-commit hook

After cloning, install the hook once:

`./hooks/install.sh`

It runs `lint.sh --staged` and blocks commits with shell syntax or whitespace errors;
shellcheck findings are only enforced with `--strict`.
