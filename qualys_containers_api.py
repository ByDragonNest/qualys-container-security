"""
qualys_containers_api.py
------------------------
API helper functions used by qualys_containers.py.

Provides:
  • jwt_generation()         – acquire a Qualys JWT
  • api_request()            – perform a GET request and return parsed JSON
  • adjust_width()           – auto-fit column widths in an existing .xlsx sheet
  • vulnerabilities_info()   – write the 'Vulnerabilities' sheet
  • software_container_list()– write the 'Software' sheet
  • compliance_test_info()   – write the 'Compliance' sheet
  • vulnerability_additional_info() – fetch description/solution for a QID
"""

from termcolor import colored
from openpyxl import load_workbook

import json
import urllib.parse
import requests
import pandas
import config as conf


# ── Authentication ────────────────────────────────────────────────────────────

def jwt_generation(username, password):
    """Request a JWT from the Qualys auth endpoint and return the token string."""
    url = f'{conf.qualys_gateway}/auth'
    headers = {'Content-Type': 'application/x-www-form-urlencoded'}
    payload = {'username': username, 'password': password, 'token': 'true'}
    response = requests.post(url, data=payload, headers=headers)

    while 'Unathorized' in response.text:   # Qualys typo – kept intentionally
        print(colored('Something went wrong, please retry', 'light_red', attrs=['bold']))
        username = input(colored('Insert your username: ', color='white', attrs=['bold']))
        password = input(colored('Insert your password: ', color='white', attrs=['bold']))
        payload = {'username': username, 'password': password, 'token': 'true'}
        response = requests.post(url, data=payload, headers=headers)

    return response.text


# ── Generic request helper ────────────────────────────────────────────────────

def api_request(url, headers):
    """Execute a GET request and return the parsed JSON response."""
    # Convert the pycurl-style list ['Key: value', ...] to a dict for requests
    headers_dict = dict(h.split(': ', 1) for h in headers)
    response = requests.get(url, headers=headers_dict)
    return response.json()


# ── Excel helpers ─────────────────────────────────────────────────────────────

def adjust_width(sheet_name, filename):
    """Auto-fit column widths for *sheet_name* inside ./container_info/<filename>.xlsx."""
    path = f'./container_info/{filename}.xlsx'
    wb = load_workbook(path)
    ws = wb[sheet_name]
    for col in ws.columns:
        max_length = 0
        col_letter = col[0].column_letter
        for cell in col:
            cell_len = len(str(cell.value)) if cell.value is not None else 0
            if cell_len > max_length:
                max_length = cell_len
        ws.column_dimensions[col_letter].width = max_length + 2
    wb.save(path)


# ── Sheet writers ─────────────────────────────────────────────────────────────

def vulnerabilities_info(container_id, container_name, vuln_filter, username, password):
    """
    Fetch vulnerability details for *container_id* and append a 'Vulnerabilities'
    sheet to the container's workbook.
    """
    jwt = jwt_generation(username, password)
    headers = ['accept: application/json', f'Authorization: Bearer {jwt}']
    base = f'{conf.qualys_gateway}/csapi/v1.3/containers/{container_id}/vuln'

    if vuln_filter.lower() == 'none':
        url = f'{base}?type=ALL&sort=vulnerabilities.qid%3Aasc'
    else:
        url = f'{base}?filter={urllib.parse.quote(vuln_filter)}&type=ALL&sort=vulnerabilities.qid%3Aasc'

    data = api_request(url, headers)
    rows = []
    print(colored("[-] Creating 'Vulnerabilities' sheet (this may take a while) …", 'blue', attrs=['bold']))

    if data.get('vulnSummary') is not None:
        for vuln in data['details']['vulns']:
            row = {
                'QID':                  vuln['qid'],
                'TITLE':                vuln['title'],
                'TYPE DETECTED':        vuln['typeDetected'],
                'RISK':                 vuln['risk'],
                'DISCOVERY TYPE':       vuln['discoveryType'][0],
                'CVE IDS':              vuln['cveids'],
                'SEVERITY':             vuln['severity'],
                'CVSS BASESCORE':       vuln['cvssInfo']['baseScore'],
                'CVSS TEMPORALSCORE':   vuln['cvssInfo']['temporalScore'],
                'CVSS ACCESSVECTOR':    vuln['cvssInfo']['accessVector'],
                'CVSS3 BASESCORE':      vuln['cvssInfo']['baseScore'],
                'CVSS3 TEMPORALSCORE':  vuln['cvssInfo']['temporalScore'],
                'PATCH AVAILABLE':      vuln['patchAvailable'],
                'QDS SCORE':            vuln['qdsScore'],
            }
            if vuln['software'] is None:
                row['SOFTWARE'] = 'null'
            else:
                sw = vuln['software'][0]
                row['SOFTWARE NAME'] = sw['name']
                row['SOFTWARE VERSION'] = sw['version']
                row['SOFTWARE PACKAGE PATH'] = sw['packagePath']
                row['SOFTWARE FIX VERSION'] = sw['fixVersion']

            # Reuse the same JWT — no need to re-authenticate for every QID
            row['DESCRIPTION'], row['SOLUTION'] = vulnerability_additional_info(jwt, vuln['qid'])
            rows.append(row)

    filename = f'{container_name}_{container_id[:10]}'
    df = pandas.DataFrame.from_dict(rows)
    with pandas.ExcelWriter(f'./container_info/{filename}.xlsx', mode='a', engine='openpyxl') as writer:
        df.to_excel(writer, sheet_name='Vulnerabilities', index=False)
    adjust_width('Vulnerabilities', filename)
    print(colored("[+] Sheet 'Vulnerabilities' correctly created", 'green', attrs=['bold']))


def software_container_list(container_id, container_name, sw_filter, username, password):
    """
    Fetch installed software for *container_id* and append a 'Software'
    sheet to the container's workbook.
    """
    jwt = jwt_generation(username, password)
    headers = ['accept: application/json', f'Authorization: Bearer {jwt}']
    base = f'{conf.qualys_gateway}/csapi/v1.3/containers/{container_id}/software'

    url = base if sw_filter.lower() == 'none' else f'{base}?filter={urllib.parse.quote(sw_filter)}'

    data = api_request(url, headers)
    rows = []
    for soft in data['data']:
        rows.append({
            'NAME':                     soft['name'],
            'VERSION':                  soft['version'],
            'PACKAGE PATH':             soft['packagePath'],
            'FIX VERSION':              soft['fixVersion'],
            'SEVERITY 5 VULNERABILITIES': soft['vulnerabilities']['severity5Count'],
            'SEVERITY 4 VULNERABILITIES': soft['vulnerabilities']['severity4Count'],
            'SEVERITY 3 VULNERABILITIES': soft['vulnerabilities']['severity3Count'],
            'SEVERITY 2 VULNERABILITIES': soft['vulnerabilities']['severity2Count'],
            'SEVERITY 1 VULNERABILITIES': soft['vulnerabilities']['severity1Count'],
        })

    filename = f'{container_name}_{container_id[:10]}'
    df = pandas.DataFrame.from_dict(rows)
    with pandas.ExcelWriter(f'./container_info/{filename}.xlsx', mode='a', engine='openpyxl') as writer:
        df.to_excel(writer, sheet_name='Software', index=False)
    adjust_width('Software', filename)
    print(colored("[+] Sheet 'Software' correctly created", 'green', attrs=['bold']))


def compliance_test_info(container_id, container_name, username, password):
    """
    Fetch CIS compliance results for *container_id* and append a 'Compliance'
    sheet to the container's workbook.
    """
    jwt = jwt_generation(username, password)
    headers = ['accept: application/json', f'Authorization: Bearer {jwt}']
    url = f'{conf.qualys_gateway}/csapi/v1.3/containers/{container_id}/compliance'

    data = api_request(url, headers)
    rows = []
    controls = data.get('controls', [])
    # Fetch up to 24 controls (API typically returns CIS Level-1/2 checks)
    for ctrl in controls[:24]:
        rows.append({
            'CONTROL ID':  ctrl['controlId'],
            'CRITICALITY': ctrl['criticality'],
            'POSTURE':     ctrl['posture'],
            'POLICY KEY':  ctrl['datapoints'][0]['key'],
        })

    filename = f'{container_name}_{container_id[:10]}'
    df = pandas.DataFrame.from_dict(rows)
    with pandas.ExcelWriter(f'./container_info/{filename}.xlsx', mode='a', engine='openpyxl') as writer:
        df.to_excel(writer, sheet_name='Compliance', index=False)
    adjust_width('Compliance', filename)
    print(colored("[+] Sheet 'Compliance' correctly created", 'green', attrs=['bold']))


def vulnerability_additional_info(jwt, qid):
    """
    Return (description, solution) strings for *qid* by querying the Qualys
    knowledge-base list configured in config.qualys_list_id.
    Accepts an already-valid JWT to avoid redundant authentication calls.
    Both strings are empty if the lookup fails.
    """
    headers = ['accept: application/json', f'Authorization: Bearer {jwt}']
    url = (f'{conf.qualys_gateway}/csapi/v1.3/list/'
           f'{conf.qualys_list_id}/vulns?filter=qid%3A{qid}&')

    try:
        result = api_request(url, headers)
        return result['data'][0]['description']['en'], result['data'][0]['solution']['en']
    except Exception:
        return '', ''
