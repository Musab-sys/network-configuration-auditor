"""Retrieve configurations through SSH only."""
import os


def fetch(device):
    from netmiko import ConnectHandler
    password = os.environ[device['password_env']]
    with ConnectHandler(
        device_type='cisco_ios', host=device['host'], username=device['username'],
        port=int(device.get('port', 22)), password=password, secret=os.environ.get(device.get('secret_env', ''), ''),
        ssh_strict=True, system_host_keys=True, alt_host_keys=bool(device.get('known_hosts')), alt_key_file=device.get('known_hosts', ''), conn_timeout=10, auth_timeout=15,
        banner_timeout=15,
    ) as connection:
        if not connection.check_enable_mode():
            connection.enable()
        output = connection.send_command('show running-config', read_timeout=60)
        if not isinstance(output, str) or not any(line.strip() == 'end' for line in output.splitlines()):
            raise ValueError('Incomplete or rejected running configuration')
        return output, connection.send_command('show ip ssh', read_timeout=20)


