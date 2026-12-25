# ofzhur.ansible.hypervisor

A KVM host whose virtual machines behave like bare metal: each has a fixed
identity, UEFI that boots from the network and then from its disk, and a
BMC of its own, Redfish and IPMI, for its power, boot device, media and
serial console. The role installs no operating system on them: that is
[ump](https://github.com/ofzhur/ump)'s, Ironic's or Metal3's, as on any
server.

```yaml
# playbooks/20-hypervisor.yml
- name: Hypervisors
  hosts: hypervisors
  become: true
  roles:
    - ofzhur.ansible.hypervisor
```

```yaml
# inventory/host_vars/hv-01.yml
hypervisor_machines:
  - name: node-01
    vcpus: 2
    memory: 4096                 # MiB
    disks: [{size: 40}]          # GiB
    nics: [{bridge: br0}]
    bmc:
      address: 192.0.2.31
      password: "{{ vault_bmc_passwords['node-01'] }}"
```

The run ends with what a provisioner needs of each machine: its MACs and
the URL of its BMC.

## Machines

| Key | Default | |
|---|---|---|
| `name` | required | A DNS label. |
| `vcpus`, `memory` | required | Cores, MiB. The host's CPU is passed through, nested virtualization included. |
| `disks` | required | 1 to 6, each `{size: GiB}`: qcow2 files `NAME-N.qcow2`, SCSI disks with a serial number and a WWN. |
| `nics` | required | Each `bridge`, `mac` (derived when not set), `model`: `virtio` (default) or `e1000e`. |
| `bmc` | none | [Its BMC](#the-bmcs). |
| `autostart` | `true` | On with the host, as a server set to power on after a power loss. |
| `state` | `present` | `absent`: turned off, its definition removed. Its disks stay. |

- The UUID, MACs, serial numbers and WWNs derive from the name: the same
  after a removal, a reinstallation of the host, or on another host. So a
  name is unique among the hypervisors of a network.
- UEFI without Secure Boot, which neither iPXE nor ump's rescue system
  boots with. It boots from the network cards in order, by the firmware's
  own PXE, IPv4 alone, then from the disks.
- An iPXE script that leaves a machine to its disk ends in `exit 1`: after
  a boot entry that succeeds (`exit`) this firmware stops in its menu.
- The serial console is `virsh console NAME`, its log
  `/var/log/libvirt/qemu/NAME-console.log`; the screen is VNC on the
  host's loopback (`virsh vncdisplay NAME`).

## What a run changes

- Power is the BMC's: a run never starts, stops or restarts a machine, but
  for one with `state: absent`. New ones are off.
- A changed definition holds from the machine's next power cycle (off and
  on; a reboot from inside is none). It replaces the boot device and the
  media set through the BMC; without a change they stay.
- A disk is created once and never changed or removed; its `size` counts
  then alone.
- A machine taken out of the list stays, without its BMC.

## The host

Ubuntu or Debian on x86_64, with virtualization on in its firmware and
nested virtualization on in KVM, as it is by default: the machines run
machines of their own. The bridges are the host's: the role makes none,
since one on the host's only card moves its address, and a mistake there
ends the connection.

The run fails before any change when there is no `/dev/kvm`, nested
virtualization is off (`nested=1` of `kvm_intel` or `kvm_amd`), a bridge is
missing, the machines leave the host less memory than
`hypervisor_memory_reserve`, a BMC's address is
in no network of the host or the host's own, or libvirt has a machine of
that name the role did not define.

## The BMCs

A BMC per machine, at an address of its own, as a server's is:
`https://ADDRESS/redfish/v1/Systems/UUID`, and `ipmi://ADDRESS` on
request. It knows its machine alone.

| Key of `bmc` | Default | |
|---|---|---|
| `address` | required | An IPv4 address in a network the host is attached to, used by nothing else. |
| `password` | required | 8 to 72 bytes; with `ipmi` 16 at most, IPMI's limit. Never logged. |
| `user` | `admin` | |
| `ipmi` | `false` | IPMI over LAN too, UDP 623. |

- Redfish is sushy-emulator, of OpenStack's
  [sushy-tools](https://docs.openstack.org/sushy-tools/latest/), the
  service `ofzhur-bmc@NAME`; IPMI is
  [VirtualBMC](https://docs.openstack.org/virtualbmc/latest/),
  `ofzhur-ipmi@NAME`. They are in no distribution: pinned releases from
  PyPI (`files/requirements.txt`) in `/opt/ofzhur-bmc`, with the
  distribution's libvirt binding.
- The service brings its address up, on the dummy interface `ofzhur-bmc`,
  and the host answers for it in its network. The host's own network
  configuration is not touched.
- The certificate is self-signed, `/etc/ofzhur/bmc/NAME/bmc.crt`, for 10
  years. Redfish's password is a bcrypt hash on the host; IPMI needs the
  password itself, in a file its service alone can read.
- Their user is in the group `libvirt`, which is as good as root on the
  host, and Redfish's server is Flask's: for a management network, not
  for the internet.
- [ofzhur.ansible.firewall](../firewall/README.md) lets in
  `hypervisor_bmc_sources`, by default the networks of the BMCs'
  addresses, announced as `hypervisor`; `hypervisor_firewall: false`
  announces nothing. A provisioner in another network has to be named.

### Boot device and media

- One set through Redfish stays until set again: `Once` is taken as
  `Continuous`. `Pxe` is the network, then the disks, as the role has it;
  `Hdd` is the disks alone.
- One set through IPMI is that device alone, with nothing after it. IPMI
  reads it back from the machine's next power cycle on.
- Virtual media are images the BMC downloads from a URL into the libvirt
  pool `default`; the certificate of an `https` URL is not checked.

### Ironic and Metal3

```yaml
# Metal3. Virtual media need no DHCP or PXE in the machine's network.
apiVersion: metal3.io/v1alpha1
kind: BareMetalHost
metadata:
  name: node-01
spec:
  online: true
  bootMACAddress: 52:54:00:00:00:01
  bootMode: UEFI
  bmc:
    address: redfish-virtualmedia+https://192.0.2.31/redfish/v1/Systems/UUID
    credentialsName: node-01-bmc
    disableCertificateVerification: true
```

The UUID and the MAC are in the last lines of the run. In Ironic itself:
driver `redfish`, `redfish_address` `https://192.0.2.31`, and
`redfish_verify_ca` the certificate's path or `false`. `ipmi://192.0.2.31`
is for network boot alone.

## Other variables

| Variable | Default | |
|---|---|---|
| `hypervisor_storage` | `/var/lib/libvirt/images` | The directory of the disks, and of the pool `default` where there is none. |
| `hypervisor_memory_reserve` | `2048` | MiB the host keeps for itself: its system, QEMU, the BMCs. |
| `hypervisor_emulation` | `false` | Without KVM, in software, on any architecture: for tests. |

A second run changes nothing. Tested on Ubuntu 24.04, 26.04 and Debian 13
in containers, with KVM and in software: machines booted from virtual
media through [sushy](https://docs.openstack.org/sushy/latest/), Ironic's Redfish
library, from the network and from their disks. On a host of another system (FreeBSD) the role
changes nothing and says so in one line. Modules: `ansible.builtin` only.
