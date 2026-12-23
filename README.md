# Network Configuration Auditor

A read-only security audit for Cisco IOS devices. This portfolio project retrieves running configurations over SSH, applies ten explicit security checks, and produces a JSON report with severity, status, reasoning and corrective suggestions.

## Quick start on Windows

Open this folder in VS Code. In its PowerShell terminal:

    powershell -ExecutionPolicy Bypass -File scripts/setup.ps1
    powershell -ExecutionPolicy Bypass -File scripts/demo.ps1

Python 3.12+ is supported. The project uses Python standard-library unittest and Netmiko. No cloud account or paid service is required.

For direct offline audits:

    .\.venv\Scripts\python.exe -m backend.main offline configs/samples/insecure-switch.cfg --unused-ports GigabitEthernet0/2 --output reports/insecure.json
    .\.venv\Scripts\python.exe -m backend.main offline configs/samples/secure-router.cfg --unused-ports --output reports/secure.json

PASS, FAIL, UNKNOWN and NA distinguish compliant settings, detected violations, insufficient evidence and inapplicable rules. A successful audit may contain FAIL findings.

## Checks

| Rule | Check | Severity |
|---|---|---|
| SEC-001 | VTY excludes Telnet and other unapproved transport | High |
| SEC-002 | SSH v2 policy or observed SSH version | High |
| SEC-003 | Enable secret | High |
| SEC-004 | Plain HTTP management disabled | Medium |
| SEC-005 | Community-based SNMP disabled | High |
| SEC-006 | Remote logging destination configured | Medium |
| SEC-007 | Declared unused switch ports shut down | Medium |
| SEC-008 | VTY idle timeout of at most ten minutes | Low |
| SEC-009 | Login or MOTD banner | Low |
| SEC-010 | NTP server configured | Medium |

The port rule requires an inventory of unused interfaces. Omitted inventory gives UNKNOWN. An explicit empty list means NA. The parser targets IOS running configurations. Logging and NTP rules check configured destinations, so actual service availability requires operational tests. Banner presence, password strength and SNMPv3 configuration require additional checks beyond this starter policy.

## GNS3 live lab

See [topology and addressing](docs/topology.md). Templates in configs/templates are CLI command sequences for installed IOU L3 and IOU L2 devices. Replace angle-bracket placeholders with lab-specific credentials. Use legitimate Cisco images already installed in GNS3.

The lab uses the dedicated VMware VMnet1 adapter. R1 forwards TCP 2221 and 2222 to the switches' SSH listeners. R1 uses TCP 22.

Before first SSH connection, verify each SSH host key against its console and add it to your OpenSSH known_hosts file. Use the correct port:

    ssh audit@192.168.232.10
    ssh -p 2221 audit@192.168.232.10
    ssh -p 2222 audit@192.168.232.10

Copy inventory.example.json to inventory.json and adjust host/ports for your lab. Optionally specify a separate known_hosts path in each inventory device. Then run:

    powershell -ExecutionPolicy Bypass -File scripts/live.ps1

The connector uses SSH host-key verification and retrieves show running-config and show ip ssh. It never applies suggested fixes. Local credentials, private host keys and live reports are excluded from Git.

## Tests

    .\.venv\Scripts\python.exe -m unittest discover -s tests -v

The sample router yields nine PASS and one NA. The insecure switch yields ten FAIL with the provided unused-port intent. Automated tests also cover invalid input, unknown port intent, banner parsing and a mocked SSH connection.

## References

- [GNS3 controller API](https://api.gns3.net/en/latest/api/v2/controller/project.html)
- [Netmiko usage](https://github.com/ktbyers/netmiko)

