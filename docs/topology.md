# GNS3 lab topology

Cisco IOU templates in the GNS3 VM are used for R1, SW1 and SW2. VPCS and Management Cloud run on the local server.

    Windows / VMware VMnet1 (192.168.232.1)
                    |
             Management Cloud
                    |
                 e0/0
                    R1
              e0/1    e0/2
               /        \
          e0/0           e0/0
          SW1            SW2
          e0/1           e0/1
            |              |
           PC1            PC2

| Node | Interface | IPv4 / mask |
|---|---|---|
| Windows | VMware Network Adapter VMnet1 | 192.168.232.1/24 |
| R1 | Ethernet0/0 | 192.168.232.10/24 |
| R1 | Ethernet0/1 | 10.10.10.1/24 |
| R1 | Ethernet0/2 | 10.20.20.1/24 |
| SW1 | VLAN 10 | 10.10.10.2/24 |
| SW2 | VLAN 20 | 10.20.20.2/24 |
| PC1 | Ethernet0 | 10.10.10.100/24 |
| PC2 | Ethernet0 | 10.20.20.100/24 |

Switch gateway is its respective R1 interface. VPCS commands:

    PC1> ip 10.10.10.100/24 10.10.10.1
    PC2> ip 10.20.20.100/24 10.20.20.1

For each IOS node enter configuration mode and apply its template. Generate RSA host keys with crypto key generate rsa general-keys modulus 2048, then exit configuration mode and save with write memory.

SW1 intentionally includes plaintext HTTP, community SNMP, permissive VTY transport and excessive idle timeout for testing. SW2 provides a hardened comparison. Keep the management cloud connected exclusively to the isolated VMnet1 host-only adapter. Use a different unused management subnet if VMnet1 differs.

R1's static NAT mappings provide SSH access to both switches without modifying Windows routes. PC1 and PC2 allow endpoint connectivity testing for the later Network Segmentation Validator project. Cisco images and device-specific private configuration are excluded from the repository.
