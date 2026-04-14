"""
qualys_images.py
----------------
Entry point for extracting Qualys Container Security data for **images**.

For each image returned by the API this script produces an Excel workbook
(saved in ./image_info/) with three sheets:
  • General Information – host metadata, risk score, vulnerability summary
  • Vulnerabilities      – per-CVE details (CVSS, QDS, software, patch info …)
  • Software             – installed packages and their vulnerability counts

Usage:
    python qualys_images.py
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
import qualys_images_api as images_api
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
        password = input(colored('Insert your password (it will not be shown): ', color='white', attrs=['bold']))
        payload = {'username': username, 'password': password, 'token': 'true'}
        response = requests.post(url, data=payload, headers=headers)

    return response.text


# ── Image listing ─────────────────────────────────────────────────────────────

def list_images(image_map):
    """
    Populate *image_map* (sha → display-name) from the cached JSON and
    print a numbered list to stdout.
    """
    with open('./lists/image_list.json') as f:
        data = json.load(f)

    counter = 1
    for image in data['data']:
        try:
            sha = image['sha']
            name = sha if image['repo'][0]['repository'] == '<none>' \
                else image['repo'][0]['repository']
            image_map[sha] = name
            print(
                colored(f'{counter}) Image id:  ', 'white', attrs=['bold']) +
                colored(sha, 'light_blue') +
                colored('\t Image name: ', 'white', attrs=['bold']) +
                colored(name, 'light_blue')
            )
            counter += 1
        except Exception:
            continue


# ── Per-image extraction ──────────────────────────────────────────────────────

def extract_image_info(image_id):
    """
    Build the 'General Information' Excel sheet and vulnerability pie chart
    for *image_id*.  Returns the sanitised image name.
    """
    with open('./lists/image_list.json') as f:
        data = json.load(f)

    image_name = ''
    for image in data['data']:
        if image['sha'] != image_id:
            continue

        image_name = (
            image_id if image['repo'][0]['repository'] == '<none>'
            else image['repo'][0]['repository'].replace('/', '-')
        )

        # ── Vulnerability severity counts ──────────────────────────────────
        sev_keys = ['severity5Count', 'severity4Count', 'severity3Count',
                    'severity2Count', 'severity1Count']
        vulnerabilities = np.array([
            0 if image['vulnerabilities'][k] is None
            else image['vulnerabilities'][k]
            for k in sev_keys
        ])
        vuln_legend = [f'Severity {5 - i} = {vulnerabilities[i]}' for i in range(5)]
        null_slices = sum(1 for v in vulnerabilities if v == 0)

        filename = f'{image_name}_{image_id[:10]}'

        # ── Create workbook ────────────────────────────────────────────────
        workbook = xlsxwriter.Workbook(f'./image_info/{filename}.xlsx')
        ws = workbook.add_worksheet('General Information')

        last_found = image.get('lastFoundOnHost')
        ws.write(0, 0, 'Last Found Hostname:')
        ws.write(0, 1, str('null' if last_found is None else last_found['hostname']))
        ws.write(1, 0, 'Last Found Host IP address:')
        ws.write(1, 1, str('null' if last_found is None else last_found['ipAddress']))
        ws.write(4, 0, 'Scan type:')
        ws.write(4, 1, 'null' if image['scanTypes'] is None else image['scanTypes'][0])
        ws.write(5, 0, 'Scan status:')
        ws.write(5, 1, 'null' if image['scanStatus'] is None else image['scanStatus'])
        ws.write(6, 0, 'Last scan:')
        ws.write(6, 1, str('null' if last_found is None else last_found['lastUpdated']))
        ws.write(7, 0, 'Risk score:')
        ws.write(7, 1, 'null' if image['riskScore'] is None else image['riskScore'])

        row = 8

        # Hosts running this image (second API call for full detail)
        jwt = jwt_generation()
        headers = ['accept: application/json', f'Authorization: Bearer {jwt}']
        url = f'{conf.qualys_gateway}/csapi/v1.3/images/{image_id}'
        buf = BytesIO()
        curl = pycurl.Curl()
        curl.setopt(curl.URL, url)
        curl.setopt(curl.HTTPHEADER, headers)
        curl.setopt(curl.WRITEDATA, buf)
        curl.perform()
        detail = json.loads(buf.getvalue().decode('utf-8'))

        for host in detail.get('host', []):
            ws.write(row, 0, 'Host:')
            ws.write(row, 1, 'null' if host['hostname'] is None else host['hostname'])
            row += 1
            ws.write(row, 0, 'IP Address:')
            ws.write(row, 1, 'null' if host['ipAddress'] is None else host['ipAddress'])
            row += 1

        row += 1
        ws.write(row, 0, 'Total vulnerabilities:')
        ws.write(row, 1, int(vulnerabilities.sum()))
        for i, label in enumerate(['Severity 5', 'Severity 4', 'Severity 3',
                                   'Severity 2', 'Severity 1']):
            row += 1
            ws.write(row, 0, f'{label} vulnerabilities:')
            ws.write(row, 1, int(vulnerabilities[i]))

        ws.autofit()
        workbook.close()

        # ── Vulnerability pie chart ────────────────────────────────────────
        if null_slices < len(vulnerabilities):
            plt.pie(vulnerabilities, autopct=lambda pct: custom_autopct(pct, vulnerabilities))
            plt.title('Vulnerabilities')
            plt.legend(vuln_legend, title='Severity Count:')
            plt.savefig(f'./pictures/{filename}.png', dpi=60)
            plt.close()

            wb = load_workbook(f'./image_info/{filename}.xlsx')
            sheet = wb['General Information']
            img = openpyxl.drawing.image.Image(f'./pictures/{filename}.png')
            img.anchor = 'F1'
            sheet.add_image(img)
            wb.save(f'./image_info/{filename}.xlsx')

        print(colored("[+] Sheet 'General Information' correctly created", 'green', attrs=['bold']))

    return image_name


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
        url = (f'{conf.qualys_gateway}/csapi/v1.3/images'
               f'?pageNumber={conf.pageNumber}&pageSize={conf.pageSize}&sort=created%3Adesc')
    else:
        encoded = urllib.parse.quote(asset_filter)
        url = (f'{conf.qualys_gateway}/csapi/v1.3/images'
               f'?filter={encoded}&pageNumber={conf.pageNumber}&pageSize={conf.pageSize}'
               f'&sort=created%3Adesc')

    # Fetch image list
    buf = BytesIO()
    curl = pycurl.Curl()
    curl.setopt(curl.URL, url)
    curl.setopt(curl.HTTPHEADER, headers)
    curl.setopt(curl.WRITEDATA, buf)
    curl.perform()

    with open('./lists/image_list.json', 'w') as f:
        json.dump(json.loads(buf.getvalue().decode('utf-8')), f, ensure_ascii=False, indent=4)
    print(colored('[+] Image list saved in image_list.json', 'green', attrs=['bold']))

    image_map = {}
    list_images(image_map)

    for sha, display_name in image_map.items():
        os.makedirs('./image_info', exist_ok=True)
        image_name = extract_image_info(sha)
        images_api.software_image_list(sha, image_name, conf.software_filter, username, password)
        images_api.vulnerabilities_info(sha, image_name, conf.vulnerability_filter, username, password)
        print(colored(f'[+] {image_name} analysis completed', 'green', attrs=['bold']))


if __name__ == '__main__':
    main()
