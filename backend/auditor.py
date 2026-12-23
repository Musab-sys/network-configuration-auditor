"""Cisco IOS configuration policy checks."""
from dataclasses import dataclass, asdict
import re


@dataclass
class Finding:
    rule: str
    severity: str
    status: str
    check: str
    detail: str
    recommendation: str


def audit(config: str, unused_ports=None, ssh_status=None) -> dict:
    """Return exactly one result per policy rule. Port intent is supplied separately."""
    if not re.search(r'^hostname\s+\S+', config, re.M | re.I):
        raise ValueError("Expected an IOS configuration containing a hostname")
    # Ignore banner bodies and comments; preserve IOS section indentation.
    lines = []
    banner_delimiter = None
    for line in config.splitlines():
        if banner_delimiter:
            if banner_delimiter in line:
                banner_delimiter = None
            continue
        match = re.match(r'^banner\s+(?:login|motd|exec)\s+(\^C|.)', line)
        if match:
            delimiter = match.group(1)
            lines.append(line)
            if delimiter not in line[match.end():]:
                banner_delimiter = delimiter
            continue
        if not line.strip().startswith('!'):
            lines.append(line)
    groups = {}
    globals_ = []
    section = None
    for line in lines:
        if not line.strip():
            continue
        if line[0].isspace():
            if section:
                groups[section].append(line.strip().lower())
        else:
            section = None
            if line.lower().startswith(('line ', 'interface ')):
                section = line.strip().lower()
                groups.setdefault(section, [])
            else:
                globals_.append(line.strip().lower())

    def has(pattern, values=globals_):
        return any(re.fullmatch(pattern, value) for value in values)

    vtys = {key: value for key, value in groups.items() if key.startswith('line vty ')}
    findings = []

    def add(number, severity, title, status, detail, fix):
        findings.append(Finding(f'SEC-{number:03}', severity, status, title, detail, fix))

    def result(ok):
        return 'PASS' if ok else 'FAIL'

    bad_vty = [key for key, values in vtys.items()
               if not has(r'transport input (?:ssh|none)', values)]
    add(1, 'HIGH', 'Telnet excluded from VTY', result(not bad_vty) if vtys else 'UNKNOWN',
        ', '.join(bad_vty) or ('All configured VTY sections restrict inbound transport.' if vtys else 'No VTY section visible.'),
        'Under each VTY range, configure transport input ssh (or none for disabled lines).')
    observed = re.search(r'SSH Enabled\s*-\s*version\s+(\d+(?:\.\d+)?)', ssh_status or '', re.I)
    if has(r'ip ssh version 1') or (observed and observed[1] != '2.0'):
        status = 'FAIL'
    elif has(r'ip ssh version 2') or (observed and observed[1] == '2.0'):
        status = 'PASS'
    else:
        status = 'UNKNOWN'
    add(2, 'HIGH', 'SSH version 2 required', status,
        'Checks IOS configuration or observed SSH server version.', 'ip ssh version 2')
    add(3, 'HIGH', 'Enable secret configured', result(has(r'enable secret\s+.+')),
        'Checks for an enable secret without exposing its value.', 'enable secret <strong-secret>')
    add(4, 'MEDIUM', 'Plain HTTP disabled', 'PASS' if has(r'no ip http server') and not has(r'ip http server') else ('FAIL' if has(r'ip http server') else 'UNKNOWN'),
        'Checks explicit plaintext HTTP state.', 'no ip http server')
    add(5, 'HIGH', 'Insecure SNMP communities absent', result(not has(r'snmp-server community\s+.+')),
        'This policy disallows all community-based SNMP v1/v2c.', 'Remove each community by its exact name and configure SNMPv3 authPriv if needed.')
    add(6, 'MEDIUM', 'Remote logging configured', result(has(r'logging (?:host )?(?:\d{1,3}(?:\.\d{1,3}){3}|\S+\.\S+)(?:\s+.*)?')),
        'Checks for a configured syslog destination.', 'logging host <syslog-address>')
    if unused_ports is None:
        status, detail = 'UNKNOWN', 'No inventory of intentionally unused switch ports supplied.'
    elif not unused_ports:
        status, detail = 'NA', 'Inventory declares no unused ports.'
    else:
        bad, missing = [], []
        for port in unused_ports:
            key = 'interface ' + port.lower()
            if key not in groups:
                missing.append(port)
            elif 'shutdown' not in groups[key] or 'no shutdown' in groups[key]:
                bad.append(port)
        status = 'FAIL' if bad else ('UNKNOWN' if missing else 'PASS')
        detail = f"Enabled: {', '.join(bad) or 'none'}; absent from config: {', '.join(missing) or 'none'}."
    add(7, 'MEDIUM', 'Declared unused ports shut down', status, detail, 'For each confirmed unused interface: shutdown.')
    timeout_bad = []
    for key, values in vtys.items():
        match = next((re.fullmatch(r'exec-timeout (\d+)(?: (\d+))?', value) for value in values if value.startswith('exec-timeout ')), None)
        if not match or not 0 < int(match[1]) * 60 + int(match[2] or 0) <= 600:
            timeout_bad.append(key)
    add(8, 'LOW', 'Explicit VTY idle timeout of 1–600 seconds', result(not timeout_bad) if vtys else 'UNKNOWN',
        ', '.join(timeout_bad) or ('All configured VTY ranges meet policy.' if vtys else 'No VTY section visible.'),
        'Under each VTY range: exec-timeout 5 0')
    add(9, 'LOW', 'Login or MOTD banner configured', result(has(r'banner (?:login|motd)\s+.+')),
        'Checks banner presence.', 'banner motd ^Authorized access only.^')
    add(10, 'MEDIUM', 'NTP server configured', result(has(r'ntp server\s+\S+(?:\s+.*)?')),
        'Checks configured NTP server presence.', 'ntp server <ntp-address>')
    hostname = re.search(r'^hostname\s+(\S+)', config, re.M | re.I)[1]
    return {'device': hostname, 'findings': [asdict(item) for item in findings]}


