# ofzhur.ansible.routeros_baseline

The whole configuration of a MikroTik router, RouterOS 7, as code: a
routed uplink, networks behind it as VLANs of one bridge, DHCP, a firewall
by zones, and access to the router itself. It is rendered to a file to be
committed, and replaces what the router has: nothing set by hand stays,
but users and their keys.

```yaml
# playbooks/router.yml
- name: Routers
  hosts: routers
  connection: local
  gather_facts: false
  serial: 1
  vars:
    routeros_apply: "{{ apply | default(false) | bool }}"
  roles:
    - ofzhur.ansible.routeros_baseline
```

```yaml
# inventory/host_vars/spine-01.yml
ansible_host: 192.0.2.5
routeros_uplink: {interface: ether1, address: 192.0.2.5/24, gateway: 192.0.2.1, dns: [192.0.2.1]}
routeros_prefix: 198.51.100.0/24
routeros_management_sources: [192.0.2.0/24, 198.51.100.0/26]
routeros_segments:
  - name: mgmt
    zone: MGMT
    vlan: 10
    address: 198.51.100.1/26
    untagged: [ether2, ether3, ether4, ether5]
    dhcp:
      pool: 198.51.100.40-198.51.100.60
      leases: [{name: server-01, mac: "00:00:5E:00:53:01", address: 198.51.100.11}]
routeros_forward:
  - {from: MGMT, to: UPLINK}
  - {from: UPLINK, to: MGMT}
```

## A run

| | |
|---|---|
| `--tags render` | Writes `routeros/HOST.rsc`; needs no router. |
| | Also uploads it and has the router check its syntax. |
| `-e apply=true` | Also asks for the router's name at the terminal, downloads a backup and an export to `.routeros-backups/` (keep it out of git: it holds secrets), resets the router into the file and waits for its end. |

- The router's syntax check (`/import … dry-run`) finds unknown commands
  and parameters, not wrong values; the role checks the variables and that
  the ports exist.
- It is off the network for about a minute and a half. The reset makes a
  new SSH host key: the role forgets the old one, takes the new one at
  first contact and prints it.
- The user (`routeros_user`, default `admin`) needs an SSH key on the
  router. For a first run at another address: `-e
  routeros_address=192.168.88.1`; `routeros_address_after` is where it is
  looked for afterwards, by default `ansible_host`.

## Variables

| Variable | Default | |
|---|---|---|
| `routeros_uplink` | required | `interface`, `address` with prefix length, `gateway`, `dns`. Not in the bridge. |
| `routeros_prefix` | required | The prefix the router owns. All segments are in it, and what is unused of it ends at the router. |
| `routeros_segments` | required | Below. |
| `routeros_management_sources` | required | Networks SSH, WinBox and WebFig are let in from. |
| `routeros_forward` | `[]` | New connections from zone to zone, `{from, to}`; `UPLINK` is one. |
| `routeros_rescue_zone` | `MGMT` | The zone with access by MAC address. |
| `routeros_masquerade` | `false` | NAT on the uplink. |
| `routeros_bgp` | none | `asn`, `enabled` (`false`), `accept` (prefixes taken from peers), `peers` (`name`, `address`, `asn`). Off, it is all there, disabled. It announces `routeros_prefix` alone. |
| `routeros_identity`, `routeros_timezone`, `routeros_ntp_servers` | the host's name, `UTC`, `pool.ntp.org` | |

A segment: `name` (its interface), `zone`, `vlan`, `address`, `untagged`
and `tagged` ports, `dhcp` (`pool`, `leases`, `lease_time`, `dns`).

## What the router lets in

- To itself: ICMP, DHCP, and SSH, WinBox and WebFig from
  `routeros_management_sources`. Telnet, FTP, the APIs, HTTPS and the
  reverse proxy are off, and so is IPv6.
- Through itself: `routeros_forward`; nothing else, from segment to
  segment either.
- WebFig is plain HTTP: its password crosses the network.

Needs RouterOS 7 with `available-from` in `/ip service`; the syntax check
fails on an older one. Tested on RouterOS 7.25.3, the Cloud Hosted
Router in QEMU, not on hardware. Modules: `ansible.builtin` only, and `ssh` and `scp` here.
