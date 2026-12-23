"""CLI for offline and live Cisco IOS audits."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

from .auditor import audit
from .connector import fetch


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    offline = modes.add_parser('offline')
    offline.add_argument('configs', nargs='+', type=Path)
    offline.add_argument('--unused-ports', nargs='*')
    live = modes.add_parser('live')
    live.add_argument('inventory', type=Path)
    for mode in (offline, live):
        mode.add_argument('--output', type=Path)
    args = parser.parse_args()
    reports, errors = [], []
    if args.mode == 'offline':
        for path in args.configs:
            try:
                reports.append(audit(path.read_text(encoding='utf-8-sig'), args.unused_ports))
            except (OSError, ValueError) as exc:
                errors.append({'device': str(path), 'error': str(exc)})
    else:
        devices = json.loads(args.inventory.read_text(encoding='utf-8-sig'))
        for device in devices:
            try:
                config, ssh_status = fetch(device)
                reports.append(audit(config, device.get('unused_ports'), ssh_status))
            except Exception as exc:
                errors.append({'device': device.get('name', device.get('host', 'unknown')), 'error': type(exc).__name__})
    counts = Counter(f['status'] for report in reports for f in report['findings'])
    result = {'summary': dict(counts), 'devices': reports, 'errors': errors}
    rendered = json.dumps(result, indent=2, ensure_ascii=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + '\n', encoding='utf-8')
    print(rendered)
    return 2 if errors else 0


if __name__ == '__main__':
    sys.exit(main())

