# Anti-Jan Security Scanner

Anti-Jan is a small Windows desktop security utility written in Python. It helps users review suspicious files and common persistence locations from one interface.

## Current features

- Scan selected folders or common locations for suspicious files using heuristic indicators
- Review running processes and Windows startup entries
- Optionally ask Microsoft Defender to scan selected paths or run a full scan with remediation disabled
- Inspect SHA-256 hashes and detection reasons
- Quarantine selected files, restore them, or permanently delete quarantined items after confirmation
- Export a local text report

## Requirements

- Windows 10 or 11
- Python 3.10 or newer with Tcl/Tk
- Optional: `pefile` for deeper PE executable inspection
- Optional: `psutil` for process inspection

Install optional dependencies from a terminal:

```powershell
py -m pip install pefile psutil
```

Start the app:

```powershell
pyw .\anti_jan.pyw
```

You can also run it with `py .\anti_jan.pyw` to see startup errors in the terminal.

## Data and privacy

The app runs locally. It does not upload scan results. Its log, ignore list, and quarantine data are stored under `%LOCALAPPDATA%\AntiTrojan` on the machine running it. Those machine-specific files are not part of this repository.

## Limitations

Anti-Jan uses simple indicators and scoring heuristics. A suspicious result is not proof that a file is malicious, and a clean result does not guarantee safety. Use Microsoft Defender or another reputable security product for protection and remediation. Review a detection before quarantining it; keep backups of important data.

This project is a personal utility and is not a replacement for a professional endpoint protection product.
