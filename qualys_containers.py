"""
qualys_containers.py
--------------------
Entry point for extracting Qualys Container Security data for **containers**.

For each container returned by the API this script produces an Excel workbook
(saved in ./container_info/) with three sheets:
  • General Information – host metadata, risk score, port mappings, vuln summary
  • Vulnerabilities      – per-CVE details (CVSS, QDS, software, patch info …)
  • Software             – installed packages and their vulnerability counts
  • Compliance           – CIS benchmark control results

Usage:
    python qualys_containers.py
    (credentials are prompted interactively; the password is never echoed)

Configuration:
    Edit config.py to set filters, page size, and the Qualys list ID.
"""

from termcolor import colored
from io import BytesIO
from openpyxl import load_workbook

import pycurl
import json
import matplotlib.pyplot as plt
import numpy as np
import qualys_containers_api as containers_api
import urllib.parse
import os
import requests
import getpass
import xlsxwriter
import config as conf
import openpyxl

username = ''
password = ''


# ── Helpers ───────────────────────────────────────────────────────────────────

def custom_autopct(pct, allvals):
    """Suppress '0%' labels on pie-chart slices that have no data."""
    absolute = round(pct / 100. * np.sum(allvals), 1)
    return f'{pct:.1f}%' if absolute != 0 else ''


def jwt_generation():
    """Obtain a short-lived JWT from the Qualys gateway and return it."""
    global username, password
    headers = {'Content-Type': 'application/x-www-form-urlencoded'}
    payload = {'username': username, 'password': password, 'token': 'true'}
    url = f'{conf.qualys_gateway}/auth'

    response = requests.post(url, data=payload, headers=headers)

    while 'Unathorized' in response.text:   # Qualys typo – kept intentionally
        print(colored('Something went wrong, please retry', 'light_red', attrs=['bold']))
        username = input(colored('Insert your username: ', color='white', attrs=['bold']))
        password = input(colored('Insert your password: ', color='white', attrs=['bold']))
        payload = {'username': username, 'password': password, 'token': 'true'}
        response = requests.post(url, data=payload, headers=headers)

    return response.text


# ── Container listing ─────────────────────────────────────────────────────────

def list_containers(container_map):
    """
    Populate *container_map* (sha → display-name) from the cached JSON and
    print a numbered list to stdout.
    """
    with open('./lists/container_list.json') as f:
        data = json.load(f)

    counter = 1
    for container in data['data']:
        if container['state'] in ('UNKNOWN', 'DELETED'):
            continue
        try:
            sha = container['sha']
            name = container['name'] + '_' + sha[:10]
            container_map[name] = sha
            print(
                colored(f'{counter}) Container id:  ', 'white', attrs=['bold']) +
                colored(sha, 'light_blue') +
                colored('\t Container name: ', 'white', attrs=['bold']) +
                colored(name, 'light_blue')
            )
            counter += 1
        except Exception:
            continue


# ── Per-container extraction ──────────────────────────────────────────────────

def extract_container_info(container_id):
    """
    Build the 'General Information' Excel sheet and vulnerability / compliance
    pie charts for *container_id*.  Returns the sanitised container name.
    """
    with open('./lists/container_list.json') as f:
        data = json.load(f)

    container_name = ''
    for container in data['data']:
        if container['sha'] != container_id:
            continue

        container_name = container['name'].replace('/', '-')

        # ── Vulnerability severity counts ──────────────────────────────────
        sev_keys = ['severity5Count', 'severity4Count', 'severity3Count',
                    'severity2Count', 'severity1Count']
        vulnerabilities = np.array([
            0 if container['vulnerabilities'][k] is None
            else container['vulnerabilities'][k]
            for k in sev_keys
        ])
        vuln_legend = [f'Severity {5 - i} = {vulnerabilities[i]}' for i in range(5)]
        null_slices = sum(1 for v in vulnerabilities if v == 0)

        filename = f'{container_name}_{container_id[:10]}'

        # ── Create workbook ────────────────────────────────────────────────
        workbook = xlsxwriter.Workbook(f'./container_info/{filename}.xlsx')
        ws = workbook.add_worksheet('General Information')

        # Host metadata
        host = container.get('host')
        ws.write(0, 0, 'Hostname:')
        ws.write(0, 1, str('null' if host is None else host['hostname']))
        ws.write(1, 0, 'Host IP address:')
        ws.write(1, 1, str('null' if host is None else host['ipAddress']))
        ws.write(2, 0, 'Associated image:')
        ws.write(2, 1, str('null' if container['imageId'] is None else container['imageId']))
        ws.write(4, 0, 'Scan type:')
        ws.write(4, 1, 'null' if container['scanTypes'] is None else container['scanTypes'][0])
        ws.write(5, 0, 'Is Root:')
        ws.write(5, 1, 'null' if container['isRoot'] is None else container['isRoot'])
        ws.write(6, 0, 'Last scan:')
        ws.write(6, 1, str('null' if host is None else host['lastUpdated']))
        ws.write(7, 0, 'Risk score:')
        ws.write(7, 1, 'null' if container['riskScore'] is None else container['riskScore'])

        # Port mappings (fetched via a second API call)
        row = 8
        jwt = jwt_generation()
        headers = ['accept: application/json', f'Authorization: Bearer {jwt}']
        url = f'{conf.qualys_gateway}/csapi/v1.3/containers/{container_id}'
        buf = BytesIO()
        curl = pycurl.Curl()
        curl.setopt(curl.URL, url)
        curl.setopt(curl.HTTPHEADER, headers)
        curl.setopt(curl.WRITEDATA, buf)
        curl.perform()
        detail = json.loads(buf.getvalue().decode('utf-8'))

        try:
            for port in detail['portMapping']:
                ws.write(row, 0, 'Host Port - Network Port:')
                ws.write(row, 1, f"{port['hostPort']} - {port['port']}")
                row += 1
        except Exception:
            pass

        row += 1
        ws.write(row, 0, 'Is Drift:')
        ws.write(row, 1, 'null' if detail['isDrift'] is None else detail['isDrift'])
        row += 1
        ws.write(row, 0, 'Privileged:')
        ws.write(row, 1, 'null' if detail['privileged'] is None else detail['privileged'])
        row += 1

        # Vulnerability summary
        ws.write(row, 0, 'Total vulnerabilities:')
        ws.write(row, 1, int(vulnerabilities.sum()))
        for i, label in enumerate(['Severity 5', 'Severity 4', 'Severity 3',
                                   'Severity 2', 'Severity 1']):
            row += 1
            ws.write(row, 0, f'{label} vulnerabilities:')
            ws.write(row, 1, int(vulnerabilities[i]))
        row += 1

        # Compliance summary
        compliance = np.array([
            container['compliance']['failCount'],
            container['compliance']['passCount'],
            container['compliance']['errorCount'],
        ])
        compl_legend = [
            f'Fail Count = {compliance[0]}',
            f'Pass Count = {compliance[1]}',
            f'Error Count = {compliance[2]}',
        ]
        ws.write(13, 4, 'Fail compliance tests:')
        ws.write(13, 5, int(compliance[0]))
        ws.write(14, 4, 'Pass compliance tests:')
        ws.write(14, 5, int(compliance[1]))
        ws.write(15, 4, 'Error compliance tests:')
        ws.write(15, 5, int(compliance[2]))
        ws.autofit()
        workbook.close()

        # ── Vulnerability pie chart ────────────────────────────────────────
        if null_slices < len(vulnerabilities):
            chart_name = f'vuln_{filename}'
            plt.pie(vulnerabilities, autopct=lambda pct: custom_autopct(pct, vulnerabilities))
            plt.title('Vulnerabilities')
            plt.legend(vuln_legend, title='Severity Count:')
            plt.savefig(f'./pictures/{chart_name}.png', dpi=60)
            plt.close()

            wb = load_workbook(f'./container_info/{filename}.xlsx')
            sheet = wb['General Information']
            img = openpyxl.drawing.image.Image(f'./pictures/{chart_name}.png')
            img.anchor = 'H1'
            sheet.add_image(img)
            wb.save(f'./container_info/{filename}.xlsx')

        # ── Compliance pie chart ───────────────────────────────────────────
        if compliance.sum() > 0:
            chart_name = f'compl_{filename}'
            plt.pie(compliance, autopct=lambda pct: custom_autopct(pct, compliance))
            plt.title('Compliance')
            plt.legend(compl_legend, title='Compliance Tests:')
            plt.savefig(f'./pictures/{chart_name}.png', dpi=60)
            plt.close()

            wb = load_workbook(f'./container_info/{filename}.xlsx')
            sheet = wb['General Information']
            img = openpyxl.drawing.image.Image(f'./pictures/{chart_name}.png')
            img.anchor = 'H18'
            sheet.add_image(img)
            wb.save(f'./container_info/{filename}.xlsx')

        print(colored("[+] Sheet 'General Information' correctly created", 'green', attrs=['bold']))

    return container_name


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    global username, password

    username = input(colored('Insert your username: ', color='white', attrs=['bold']))
    password = getpass.getpass(
        colored('Insert your password (it will not be shown): ', color='white', attrs=['bold'])
    )

    jwt = jwt_generation()
    headers = ['accept: application/json', f'Authorization: Bearer {jwt}']

    asset_filter = conf.filter
    if asset_filter.lower() == 'none':
        url = (f'{conf.qualys_gateway}/csapi/v1.3/containers'
               f'?pageNumber={conf.pageNumber}&pageSize={conf.pageSize}&sort=created%3Adesc')
    else:
        encoded = urllib.parse.quote(asset_filter)
        url = (f'{conf.qualys_gateway}/csapi/v1.3/containers'
               f'?filter={encoded}&pageNumber={conf.pageNumber}&pageSize={conf.pageSize}'
               f'&sort=created%3Adesc')

    # Fetch container list
    buf = BytesIO()
    curl = pycurl.Curl()
    curl.setopt(curl.URL, url)
    curl.setopt(curl.HTTPHEADER, headers)
    curl.setopt(curl.WRITEDATA, buf)
    curl.perform()

    with open('./lists/container_list.json', 'w') as f:
        json.dump(json.loads(buf.getvalue().decode('utf-8')), f, ensure_ascii=False, indent=4)
    print(colored('[+] Container list saved in container_list.json', 'green', attrs=['bold']))

    container_map = {}
    list_containers(container_map)

    for display_name, sha in container_map.items():
        os.makedirs('./container_info', exist_ok=True)
        container_name = extract_container_info(sha)
        containers_api.compliance_test_info(sha, container_name, username, password)
        containers_api.software_container_list(sha, container_name, conf.software_filter, username, password)
        containers_api.vulnerabilities_info(sha, container_name, conf.vulnerability_filter, username, password)
        print(colored(f'[+] {container_name} analysis completed', 'magenta', attrs=['bold']))


if __name__ == '__main__':
    main()
