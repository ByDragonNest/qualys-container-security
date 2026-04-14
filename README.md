# Qualys Container Security Extractor

A Python CLI tool that automates data extraction from the **Qualys Container Security** module via the [Qualys CS API v1.3](https://www.qualys.com/documentation/).

For each scanned asset (container or image) the tool produces a multi-sheet Excel workbook containing:

| Sheet | Content |
|---|---|
| General Information | Host metadata, risk score, port mappings, severity summary, pie charts |
| Vulnerabilities | Per-CVE details: QID, CVSS v2/v3, QDS, CVE IDs, patch availability, description, solution |
| Software | Installed packages with per-severity vulnerability counts |
| Compliance | CIS benchmark control results (containers only) |

---

## Requirements

- Python 3.10+
- A Qualys subscription with Container Security enabled (EU platform: `qg2.apps.qualys.eu`)
- `libcurl` development headers (`pycurl` dependency)

```bash
pip install -r requirements.txt
```

---

## Configuration

Edit **`config.py`** before running:

```python
# Pagination
pageNumber = '1'
pageSize   = '50'          # max 100

# Asset filter  (Qualys CS API query syntax, or 'none' for no filter)
filter = 'host.ipAddress:"192.168.1.10"'

# Software / vulnerability sub-filters  ('none' = return all)
software_filter      = 'none'
vulnerability_filter = 'none'

# Your Qualys knowledge-base list UUID
# Find it: Qualys UI → Container Security → Vulnerability Lists → copy UUID
qualys_list_id = 'YOUR-LIST-UUID-HERE'
```

---

## Usage

### Containers

```bash
python qualys_containers.py
```

Outputs to `./container_info/<container_name>_<sha10>.xlsx`

### Images

```bash
python qualys_images.py
```

Outputs to `./image_info/<image_name>_<sha10>.xlsx`

Credentials are prompted at runtime and the password is never echoed to the terminal.

---

## Output directory structure

```
qualys-container-security/
├── container_info/      # Generated Excel workbooks (containers)
├── image_info/          # Generated Excel workbooks (images)
├── lists/               # Cached API responses (JSON)
├── pictures/            # Pie chart PNGs embedded in the workbooks
├── config.py            # Edit this before running
├── qualys_containers.py
├── qualys_containers_api.py
├── qualys_images.py
└── qualys_images_api.py
```

The four output directories are listed in `.gitignore` — their contents are never committed.

---

## File reference

| File | Role |
|---|---|
| `qualys_containers.py` | Entry point – containers |
| `qualys_containers_api.py` | API helpers for containers (vuln, software, compliance sheets) |
| `qualys_images.py` | Entry point – images |
| `qualys_images_api.py` | API helpers for images (vuln, software sheets) |
| `config.py` | Runtime configuration (filters, pagination, list UUID) |

---

## Notes

- The Qualys CS API gateway used is the **EU** endpoint (`qg2.apps.qualys.eu`). Change the base URLs in the scripts if your subscription uses a different platform.
- The `vulnerability_additional_info()` function issues one extra API call per vulnerability to retrieve the human-readable description and solution. On containers/images with many CVEs this makes the **Vulnerabilities** sheet the slowest step.
- `pycurl` requires `libcurl` headers at build time. On Debian/Ubuntu: `sudo apt install libcurl4-openssl-dev`.
