# Broccoli Security Auditor

Broccoli Security Auditor is a multi-platform Cisco configuration auditing tool with a desktop GUI. It provides automated compliance assessment for NX-OS, IOS-XE, and IOS-XR configurations, delivering structured analysis and Excel-based reporting aligned with Broccoli security standards from Cisco Systems.

## Repository layout

```text
.
├── main.py                 # Root entry point
├── pyproject.toml          # Project metadata and CLI entry point
├── requirements.txt        # Minimal dependency install
├── run.sh                  # Convenience launcher for macOS/Linux
├── run.bat                 # Convenience launcher for Windows
├── Core/
│   ├── broccoli_gui.py
│   ├── broccoli_IOSXE.py
│   ├── broccoli_IOSXR.py
│   ├── broccoli_NXOS.py
│   └── platform_detector.py
├── LICENSE
├── CONTRIBUTING.md
└── SECURITY.md
```

## Quick start

### Option 1: run directly
```bash
pip install -r requirements.txt
python main.py
```

### Option 2: install as a local CLI
```bash
pip install .
broccoli
```

## What the tool does

- Loads one or more configuration files from the GUI
- Detects platform automatically or lets the user choose the platform
- Runs the relevant auditor for NX-OS, IOS-XE, or IOS-XR
- Displays audit progress in the GUI
- Produces Excel-based report output

## Requirements

- Python 3.10+
- `openpyxl`

## Notes for developers

- The auditing logic lives in `Core/`
- `main.py` exists so the project can be launched cleanly from the repository root
- The code logic was intentionally left unchanged; this repository structure is meant to improve usability and onboarding

## Suggested first checks after cloning

1. Create and activate a virtual environment
2. Install dependencies with `pip install -r requirements.txt`
3. Launch with `python main.py`
4. Add sample config files in the GUI and verify report generation


