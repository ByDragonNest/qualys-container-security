# ─────────────────────────────────────────────────────────────────────────────
# Qualys Container Security - Configuration
# ─────────────────────────────────────────────────────────────────────────────
# Edit this file to customise which assets and vulnerabilities are retrieved.
# All filters follow the Qualys Container Security API query syntax.
# Set a value to 'none' to disable that filter and retrieve everything.

# ── Pagination ────────────────────────────────────────────────────────────────
# pageNumber : page index to retrieve (1-based)
# pageSize   : number of records per page (max accepted by the API: 100)
pageNumber = '1'
pageSize = '50'

# ── Asset filter ──────────────────────────────────────────────────────────────
# Restricts which containers/images are retrieved.
# Examples:
#   filter = 'host.ipAddress:"192.168.1.10"'
#   filter = 'host.hostname:"prod-worker-01"'
#   filter = 'none'   → retrieve all assets (no filter applied)
filter = 'none'

# ── Software filter ───────────────────────────────────────────────────────────
# Restricts the software packages returned for each asset.
# Example: software_filter = 'name:"openssl"'
software_filter = 'none'

# ── Vulnerability filter ──────────────────────────────────────────────────────
# Restricts the vulnerabilities returned for each asset.
# Example: vulnerability_filter = 'severity:5'
vulnerability_filter = 'none'

# ── Qualys platform URL ───────────────────────────────────────────────────────
# Base URL of the Qualys gateway for your region/platform.
# Common values:
#   EU  platform (qg2) → 'https://gateway.qg2.apps.qualys.eu'
#   US1 platform       → 'https://gateway.qg1.apps.qualys.com'
#   US2 platform       → 'https://gateway.qg2.apps.qualys.com'
#   UK  platform       → 'https://gateway.qg1.apps.qualys.co.uk'
# See https://www.qualys.com/documentation/ for the full list.
qualys_gateway = 'https://gateway.qg2.apps.qualys.eu'

# ── Qualys list ID ────────────────────────────────────────────────────────────
# The UUID of the Qualys knowledge-base list used to retrieve vuln details
# (description and solution).  Replace with your own list ID.
# To find it: Qualys UI → Container Security → Vulnerability Lists → copy UUID.
qualys_list_id = 'YOUR-LIST-UUID-HERE'
