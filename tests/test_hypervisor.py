# Copyright (c) 2026 Oleg Zhurko <oleg@zhurko.de>
# MIT License (see LICENSE)

"""Tests of the role ofzhur.ansible.hypervisor.

The checks run the ansible CLI found on PATH only. The scenarios also run
Docker and the internet (apt, PyPI): a hypervisor (Ubuntu 24.04 and 26.04,
Debian 13) with systemd, reached over SSH as the user ump the way ump
leaves a server, a bridge br0 in it with a DHCP and TFTP server, and the
role's machines, with KVM where there is one on x86_64, else in software
(hypervisor_emulation). Their BMCs are used from a neighbour, a network
namespace on that bridge: a machine boots from virtual media through
sushy, Ironic's Redfish library, then from the network into iPXE, which
exits, and from its disk, as ump has its machines boot. Without Docker
they are skipped.

    python3 tests/test_hypervisor.py
"""

import json
import re
import subprocess
import time
import unittest

import test_host
from test_users import AS_UMP, CHECK_ENV, docker, have_docker, recap

Infra = test_host.Infra

PLAYBOOK = """\
- name: Hypervisors
  hosts: hypervisors
  become: true
  roles:
    - ofzhur.ansible.hypervisor
"""

LOCAL = """\
plugin: ofzhur.ansible.host
groups: [common, hypervisors]
vars:
  ansible_connection: local
  ansible_python_interpreter: /nonexistent/python
  ump_admin: ump
"""

SECRET = 'test-pw-7f3a9c'

SETTINGS = f"""\
hypervisor_machines:
  - name: node-01
    vcpus: 2
    memory: 1024
    disks: [{{size: 4}}, {{size: 2}}]
    nics: [{{bridge: br0}}]
    bmc: {{address: 192.0.2.31, password: {SECRET}}}
"""

SECOND = f"""\
  - name: node-02
    vcpus: 1
    memory: 256
    disks: [{{size: 1}}]
    nics: [{{bridge: br0}}]
    bmc: {{address: 192.0.2.32, password: other-{SECRET}, user: ops}}
"""


class Checks(unittest.TestCase):
    """The role resolves; a bad setting fails before the first change."""

    def infra(self, settings=SETTINGS, playbook=PLAYBOOK):
        i = Infra({
            'inventory/hosts/hv-01.yml': LOCAL,
            'inventory/group_vars/hypervisors/hypervisor.yml': settings,
            'playbooks/hypervisor.yml': playbook,
        })
        self.addCleanup(i.close)
        return i

    def run_role(self, settings):
        return self.infra(settings).run('ansible-playbook', 'playbooks/hypervisor.yml', '--check', '-e', 'ansible_become=false',
                                        env=CHECK_ENV)

    def assertRefused(self, settings, message):
        r = self.run_role(settings)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn(message, ' '.join(r.stdout.split()))
        self.assertNotIn(SECRET, r.stdout + r.stderr)
        self.assertNotIn('Look at the host', r.stdout)
        self.assertEqual(recap(r.stdout)['hv-01']['changed'], 0)

    def test_syntax(self):
        r = self.infra().run('ansible-playbook', '--syntax-check', 'playbooks/hypervisor.yml')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_documentation(self):
        r = self.infra().run('ansible-doc', '-t', 'role', 'ofzhur.ansible.hypervisor')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('hypervisor_machines', re.sub(r'\x1b\[[0-9;]*m', '', r.stdout))

    def test_other_system(self):
        i = self.infra(playbook=PLAYBOOK + test_host.OTHER_SYSTEM)
        i.write('inventory/host_vars/hv-01.yml', 'test_system: FreeBSD\n')
        r = i.run('ansible-playbook', 'playbooks/hypervisor.yml', '-e', 'ansible_become=false', env=CHECK_ENV)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('role hypervisor: Linux only; skipped on FreeBSD', r.stdout)

    def test_valid(self):
        for settings in (SETTINGS,
                         SETTINGS + '  - {name: old, state: absent}\n',
                         SETTINGS.replace('{bridge: br0}', '{bridge: br0, mac: "0C:C4:7A:AA:BB:01", model: e1000e}'),
                         SETTINGS + SECOND,
                         SETTINGS.replace('address: 192', 'ipmi: true, address: 192'),
                         SETTINGS[:SETTINGS.index('    bmc:')],
                         'hypervisor_machines: []\n'):
            with self.subTest(settings):
                r = self.run_role(settings)
                # the checks pass; the run goes on to the host (no interpreter there)
                failed_at = r.stdout[:r.stdout.index('fatal: [hv-01]')].rsplit('TASK [', 1)[1]
                self.assertTrue(failed_at.startswith('ofzhur.ansible.hypervisor : Look at the host]'), r.stdout)

    def test_invalid(self):
        second = ('  - {name: node-02, vcpus: 1, memory: 1024, disks: [{size: 1}], nics: [{bridge: br0, mac: "%s"}]}\n')
        cases = {
            'unknown key': (SETTINGS + '    cpus: 2\n', 'Supported parameters include'),
            'model': (SETTINGS.replace('bridge: br0', 'bridge: br0, model: ne2000'), 'Validation of arguments failed'),
            'name': (SETTINGS.replace('node-01', 'Node_1'), 'machine Node_1: name: a DNS label'),
            'twice': (SETTINGS + second.replace('node-02', 'node-01') % '0c:c4:7a:aa:bb:01', 'machine node-01: twice'),
            'vcpus': (SETTINGS.replace('    vcpus: 2\n', ''), 'machine node-01: vcpus: 1 or more'),
            'memory': (SETTINGS.replace('1024', '4'), 'machine node-01: memory: MiB, 256 or more'),
            'disks': (SETTINGS.replace('[{size: 4}, {size: 2}]', '[]'), 'machine node-01: disks: 1 to 6'),
            'nics': (SETTINGS.replace('[{bridge: br0}]', '[]'), 'machine node-01: nics: 1 or more'),
            'multicast': (SETTINGS + second % '01:c4:7a:aa:bb:01', 'is no unicast MAC'),
            'same mac': (SETTINGS + second % '0c:c4:7a:aa:bb:01' + second.replace('node-02', 'node-03') % '0C:C4:7A:AA:BB:01',
                         "machine node-03: nics: mac: 0c:c4:7a:aa:bb:01 is another interface's"),
            'bridge': (SETTINGS.replace('br0', "br0'/>"), 'nics: bridge: 1-15 letters'),
            'storage': (SETTINGS + 'hypervisor_storage: "/srv/a b"\n', 'hypervisor_storage: an absolute path'),
            'no password': (SETTINGS.replace(f', password: {SECRET}', ''), 'missing required arguments: password'),
            'no address': (SETTINGS.replace('address: 192.0.2.31, ', ''), 'missing required arguments: address'),
            'short password': (SETTINGS.replace(SECRET, 'secret'), 'machine node-01: bmc: password: 8 to 72 bytes'),
            'long for ipmi': (SETTINGS.replace(SECRET, SECRET + '-long, ipmi: true'), 'machine node-01: bmc: password: 8 to 72 bytes, with ipmi 16'),
            'address': (SETTINGS.replace('192.0.2.31', '192.0.2.310'), 'machine node-01: bmc: address: 192.0.2.310 is no IPv4 address'),
            'same address': (SETTINGS + SECOND.replace('.32', '.31'), 'machine node-02: bmc: address: 192.0.2.31 is taken'),
            'user': (SETTINGS + SECOND.replace('ops', '"o:s"'), 'machine node-02: bmc: user: 1-16 letters'),
        }
        for name, (settings, message) in cases.items():
            with self.subTest(name):
                self.assertRefused(settings, message)


DOCKERFILE = """\
FROM {base}
RUN apt-get update \\
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \\
      systemd systemd-sysv openssh-server python3 python3-apt sudo iproute2 curl dnsmasq-base ipxe efi-shell-x64 dosfstools mtools \\
      xorriso ipmitool python3-venv \\
 && rm -rf /var/lib/apt/lists/* \\
 && python3 -m venv /opt/ironic && /opt/ironic/bin/pip install -q sushy \\
 && useradd -m -s /bin/bash ump \\
 && echo 'ump ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-ump-ump && chmod 440 /etc/sudoers.d/90-ump-ump
CMD ["/sbin/init"]
"""

HOST = """\
plugin: ofzhur.ansible.host
groups: [common, hypervisors]
vars:
  ansible_host: 127.0.0.1
  ansible_port: {port}
  ump_admin: ump
  ansible_ssh_private_key_file: {dir}/ump
  ansible_ssh_common_args: -o UserKnownHostsFile={dir}/known_hosts -o IdentitiesOnly=yes
"""

# The network of the machines: the firmware gets iPXE, iPXE a script that
# leaves the machine to its disk: exit 1, for after a boot entry that
# succeeds UEFI goes to its menu, not to the next entry.
NETWORK = """\
set -e
ip link add br0 type bridge
ip address add 192.0.2.5/24 dev br0
ip link set br0 up
ip netns add neighbour
ip link add neighbour type veth peer name eth0 netns neighbour
ip link set neighbour master br0 up
ip -n neighbour address add 192.0.2.50/24 dev eth0
ip -n neighbour link set eth0 up
mkdir -p /srv/tftp
cp /usr/lib/ipxe/snponly.efi /srv/tftp/ 2>/dev/null || cp /usr/lib/ipxe/ipxe.efi /srv/tftp/snponly.efi
printf '#!ipxe\\nexit 1\\n' > /srv/tftp/boot.ipxe
dnsmasq --interface=br0 --bind-interfaces --port=0 --log-dhcp --log-facility=/var/log/dnsmasq.log \\
  --dhcp-range=192.0.2.100,192.0.2.199 --enable-tftp --tftp-root=/srv/tftp \\
  --dhcp-match=set:ipxe,175 --dhcp-match=set:efi64,option:client-arch,7 \\
  --dhcp-boot=tag:ipxe,boot.ipxe --dhcp-boot=tag:!ipxe,tag:efi64,snponly.efi
"""

# A disk that boots: the UEFI shell, which says so on the console.
DISK = """\
set -e
truncate -s 64M /tmp/esp.raw
mkfs.vfat /tmp/esp.raw >/dev/null
mmd -i /tmp/esp.raw ::/EFI ::/EFI/BOOT
mcopy -i /tmp/esp.raw "$(find /usr/share -iname 'shellx64.efi' | head -n 1)" ::/EFI/BOOT/BOOTX64.EFI
printf 'echo BOOTED-FROM-DISK\\r\\n' > /tmp/startup.nsh
mcopy -i /tmp/esp.raw /tmp/startup.nsh ::/startup.nsh
qemu-img convert -n -f raw -O qcow2 /tmp/esp.raw /var/lib/libvirt/images/node-01-0.qcow2
"""

# An image that boots, as Ironic makes them: UEFI alone.
MEDIA = """\
set -e
mkdir -p /srv/media/iso
truncate -s 8M /srv/media/iso/efi.img
mkfs.vfat /srv/media/iso/efi.img >/dev/null
mmd -i /srv/media/iso/efi.img ::/EFI ::/EFI/BOOT
mcopy -i /srv/media/iso/efi.img "$(find /usr/share -iname 'shellx64.efi' | head -n 1)" ::/EFI/BOOT/BOOTX64.EFI
printf 'echo BOOTED-FROM-CD\\r\\n' > /tmp/startup.nsh
mcopy -i /srv/media/iso/efi.img /tmp/startup.nsh ::/startup.nsh
xorriso -as mkisofs -quiet -o /srv/media/boot.iso -e efi.img -no-emul-boot /srv/media/iso
cd /srv/media
nohup python3 -m http.server 8080 --bind 192.0.2.5 >/dev/null 2>&1 &
"""

# What Ironic does with a machine whose boot_interface is
# redfish-virtual-media, with its library.
IRONIC = """\
import sys
import sushy
address, uuid, password, step = sys.argv[1:]
root = sushy.Sushy('https://' + address, username='admin', password=password, verify='/tmp/bmc.crt')
system = root.get_system('/redfish/v1/Systems/' + uuid)
cd, = [m for m in system.virtual_media.get_members() if sushy.VIRTUAL_MEDIA_CD in m.media_types]
if step == 'boot':
    cd.insert_media('http://192.0.2.5:8080/boot.iso')
    system.set_system_boot_options(target=sushy.BOOT_SOURCE_TARGET_CD, enabled=sushy.BOOT_SOURCE_ENABLED_ONCE)
    system.reset_system(sushy.RESET_ON)
else:
    system.reset_system(sushy.RESET_FORCE_OFF)
    cd.eject_media()
    system.set_system_boot_options(target=sushy.BOOT_SOURCE_TARGET_PXE, enabled=sushy.BOOT_SOURCE_ENABLED_CONTINUOUS)
system.refresh()
print(system.power_state)
"""


class Scenario:
    """A hypervisor, its machines made, booted, changed and removed, step by step."""

    BASE = None

    @classmethod
    def setUpClass(cls):
        if not have_docker():
            raise unittest.SkipTest('Docker is not available')
        tag = cls.BASE.replace(':', '-')
        image = f'ofzhur-test-hypervisor:{tag}'
        docker('build', '-q', '-t', image, '-', input=DOCKERFILE.format(base=cls.BASE))
        cls.infra = Infra({'playbooks/hypervisor.yml': PLAYBOOK})
        cls.addClassCleanup(cls.infra.close)
        d = cls.infra.dir
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'ump@test', '-f', f'{d}/ump'], check=True)
        with open(f'{d}/ump.pub') as f:
            key = f.read()
        cls.name = f'ofzhur-test-hypervisor-{tag}'
        docker('rm', '-f', '-v', cls.name, check=False)
        cls.addClassCleanup(docker, 'rm', '-f', '-v', cls.name, check=False)
        docker('run', '-d', '--name', cls.name, '--hostname', 'hv-01', '--privileged', '--cgroupns=private',
               '--tmpfs', '/run', '--tmpfs', '/run/lock', '-v', '/var/lib/libvirt', '-p', '127.0.0.1::22', image)
        docker('exec', '-i', cls.name, 'sh', '-c',
               'install -d -m 700 -o ump -g ump /home/ump/.ssh && cat > /home/ump/.ssh/authorized_keys'
               ' && chown ump:ump /home/ump/.ssh/authorized_keys && chmod 600 /home/ump/.ssh/authorized_keys', input=key)
        port = docker('port', cls.name, '22/tcp').stdout.split()[0].rsplit(':', 1)[1]
        cls.infra.write('inventory/hosts/hv-01.yml', HOST.format(port=port, dir=d))
        for _ in range(60):
            r = cls.infra.run('ansible', 'all', '-m', 'ansible.builtin.ping', *AS_UMP)
            if r.returncode == 0:
                break
            time.sleep(1)
        else:
            raise AssertionError(f'the hypervisor is not reachable over SSH:\n{r.stdout}{r.stderr}')
        # /dev/kvm has the number of the group kvm outside, not the container's,
        # whose systemd sets its mode at the start
        cls.kvm = docker('exec', cls.name, 'sh', '-c', 'test "$(uname -m)" = x86_64 && ! grep -qx "[N0]" /sys/module/kvm_*/parameters/nested'
                         ' && chmod 666 /dev/kvm', check=False).returncode == 0

    def settings(self, settings=SETTINGS):
        self.infra.write('inventory/group_vars/hypervisors/hypervisor.yml', settings + f"""\
hypervisor_emulation: {json.dumps(not self.kvm)}
""")

    def play(self, *args, fails=False):
        r = self.infra.run('ansible-playbook', 'playbooks/hypervisor.yml', *AS_UMP, *args)
        self.assertEqual(r.returncode != 0, fails, r.stdout + r.stderr)
        self.assertNotIn(SECRET, r.stdout + r.stderr)
        return r.stdout, recap(r.stdout)['hv-01']['changed']

    def out(self, command):
        r = docker('exec', self.name, 'sh', '-c', command, check=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout

    def redfish(self, path, body=None, method=None, password=SECRET, user='admin', address='192.0.2.31', name='node-01'):
        """The status and the answer of a BMC to the neighbour, its certificate checked."""
        out = self.out(f"ip netns exec neighbour curl -sS --cacert /etc/ofzhur/bmc/{name}/bmc.crt -u {user}:{password} -w '\\n%{{http_code}}'"
                       + (f" -X {method or 'POST'} -H 'Content-Type: application/json' -d '{json.dumps(body)}'" if body is not None else '')
                       + f' https://{address}/redfish/v1/{path}')
        text, status = out.rsplit('\n', 1)
        return int(status), json.loads(text) if text.strip().startswith('{') else text

    def ipmi(self, command, password=SECRET):
        return docker('exec', self.name, 'ip', 'netns', 'exec', 'neighbour', 'ipmitool', '-I', 'lanplus', '-H', '192.0.2.31',
                      '-U', 'admin', '-P', password, *command.split(), check=False)

    def uuid(self, name='node-01'):
        return self.out(f'virsh domuuid {name}').strip()

    def until(self, seconds, command, text):
        for _ in range(seconds):
            out = docker('exec', self.name, 'sh', '-c', command, check=False).stdout
            if text in out:
                return out
            self.assertNotIn('BootManagerMenuApp', out, 'the firmware is in its menu')
            time.sleep(1)
        self.fail(f'no {text} within {seconds} s:\n{out[-4000:]}')

    def test_0_refused(self):
        # no bridge yet, and nothing is changed
        self.settings()
        out, changed = self.play(fails=True)
        self.assertIn('hv-01: no bridge br0', ' '.join(out.split()))
        self.assertEqual(changed, 0)
        self.out(NETWORK)
        for settings, message in (
                (SETTINGS.replace('1024', '10000000'), 'the machines have 10000000 MiB, the host'),
                (SETTINGS + 'hypervisor_memory_reserve: 10000000\n', 'of which it keeps 10000000'),
                (SETTINGS.replace('192.0.2.31', '192.0.2.5'), 'the address 192.0.2.5 of a BMC is one of the host itself'),
                (SETTINGS.replace('192.0.2.31', '198.51.100.31'), 'the address 198.51.100.31 of a BMC is in no network of the host')):
            self.settings(settings)
            out, changed = self.play(fails=True)
            self.assertIn(message, ' '.join(out.split()))
            self.assertEqual(changed, 0)

    def test_0_nested(self):
        if not self.kvm:
            self.skipTest('no KVM')
        self.settings()
        off = 'for f in /sys/module/kvm_*/parameters/nested; do'
        self.out(f'echo N > /tmp/off; {off} mount --bind /tmp/off $f; done')
        try:
            out, changed = self.play(fails=True)
        finally:
            self.out(f'{off} umount $f; done')
        self.assertIn('turn on nested virtualization', ' '.join(out.split()))
        self.assertEqual(changed, 0)

    def test_1_check(self):
        self.settings()
        self.play('--check')
        self.assertEqual(self.out('command -v virsh; ls /etc/ofzhur 2>/dev/null; true'), '')

    def test_2_run(self):
        self.settings(SETTINGS + SECOND)
        out, _ = self.play()
        self.assertIn('https://192.0.2.31/redfish/v1/Systems/' + self.uuid(), out)
        self.assertNotIn('ipmi://', out)
        # defined, and off: power is the BMC's
        self.assertEqual(self.out('virsh domstate node-01').strip(), 'shut off')
        self.assertEqual(self.play()[1], 0)
        self.assertEqual(self.play('--check')[1], 0)

    def test_3_bmc(self):
        self.until(30, 'ss -ltn', '192.0.2.31:443')
        self.until(30, 'ss -ltn', '192.0.2.32:443')
        self.assertEqual(self.redfish('Systems', password='wrong-password')[0], 401)
        # each has its password, and its machine alone
        second = {'address': '192.0.2.32', 'name': 'node-02'}
        self.assertEqual(self.redfish('Systems', **second)[0], 401)
        second.update(user='ops', password=f'other-{SECRET}')
        for name, bmc in (('node-01', {}), ('node-02', second)):
            status, systems = self.redfish('Systems', **bmc)
            self.assertEqual((status, [m['@odata.id'] for m in systems['Members']]), (200, ['/redfish/v1/Systems/' + self.uuid(name)]))
        self.assertNotEqual(self.redfish('Systems/' + self.uuid('node-02'))[0], 200)
        reset = f'Systems/{self.uuid("node-02")}/Actions/ComputerSystem.Reset'
        self.assertNotIn(self.redfish(reset, {'ResetType': 'On'})[0], (200, 202, 204))
        self.assertEqual(self.out('virsh domstate node-02').strip(), 'shut off')
        self.assertEqual(self.out('stat -c "%U:%G %a" /etc/ofzhur/bmc/node-01/htpasswd /etc/ofzhur/bmc/node-01/bmc.key').split('\n')[:2],
                         ['root:ofzhur-bmc 640'] * 2)
        # one that dies comes back, address and all
        self.out('systemctl kill -s KILL ofzhur-bmc@node-02')
        time.sleep(6)
        self.until(30, 'ss -ltn', '192.0.2.32:443')
        self.assertEqual(self.redfish('Systems', **second)[0], 200)

    def test_3_foreign(self):
        self.out("virsh dumpxml node-01 | sed -e '/<uuid>/d' -e 's/node-01/other/g' -e '/<mac /d' -e '/<ofzhur:/d'"
                 " | virsh define /dev/stdin")
        self.settings(SETTINGS.replace('node-01', 'other'))
        out, changed = self.play(fails=True)
        self.assertIn("machines in libvirt the role did not define: other", ' '.join(out.split()))
        self.assertEqual(changed, 0)
        self.out('virsh undefine other --nvram')

    def test_3_swap(self):
        # two BMCs that swap their addresses; then one is taken out
        swapped = (SETTINGS + SECOND).replace('.31', '.0').replace('.32', '.31').replace('.0,', '.32,')
        self.settings(swapped)
        self.play()
        self.until(30, 'ss -ltn', '192.0.2.31:443')
        self.until(30, 'ss -ltn', '192.0.2.32:443')
        self.assertEqual(self.redfish('Systems/' + self.uuid(), address='192.0.2.32')[0], 200)
        self.assertEqual(self.play()[1], 0)
        self.settings()
        self.play()
        self.until(30, 'ss -ltn', '192.0.2.31:443')
        self.assertEqual(self.redfish('Systems/' + self.uuid())[0], 200)
        self.assertNotIn('192.0.2.32', self.out('ss -ltn; ip -4 address show dev ofzhur-bmc'))
        self.assertEqual(self.out('ls -d /etc/ofzhur/bmc/*/ /var/lib/ofzhur-bmc/*').split(),
                         ['/etc/ofzhur/bmc/node-01/', '/var/lib/ofzhur-bmc/node-01'])
        self.assertEqual(self.out('virsh domstate node-02').strip(), 'shut off')
        self.assertEqual(self.play()[1], 0)

    def ironic(self, step):
        self.out('cp /etc/ofzhur/bmc/node-01/bmc.crt /tmp/bmc.crt')
        r = docker('exec', '-i', self.name, 'ip', 'netns', 'exec', 'neighbour', '/opt/ironic/bin/python', '-', '192.0.2.31',
                   self.uuid(), SECRET, step, input=IRONIC, check=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout

    def test_4_boot_1_media(self):
        # an empty machine, as Ironic finds it
        self.out(MEDIA)
        self.until(10, 'ss -ltn', ':8080')
        self.assertIn('ON', self.ironic('boot').upper())
        self.assertIn("device='cdrom'", self.out('virsh dumpxml --inactive node-01'))
        self.until(300, 'cat /var/log/libvirt/qemu/node-01-console.log', 'BOOTED-FROM-CD')
        self.assertEqual(self.play()[1], 0)
        self.assertIn('OFF', self.ironic('eject').upper())
        self.assertNotIn("device='cdrom'", self.out('virsh dumpxml --inactive node-01'))

    def test_4_boot_2_network(self):
        self.out(DISK)
        system = 'Systems/' + self.uuid()
        self.assertEqual(self.redfish(system)[1]['PowerState'], 'Off')
        self.assertEqual(self.redfish(f'{system}/Actions/ComputerSystem.Reset', {'ResetType': 'On'})[0], 204)
        self.assertEqual(self.redfish(system)[1]['PowerState'], 'On')
        # the firmware's own PXE, then iPXE, then the disk
        log = self.until(300, 'cat /var/log/dnsmasq.log', 'boot.ipxe to')
        self.assertIn('vendor class: PXEClient:Arch:00007', log)
        self.assertIn('snponly.efi to', log)
        self.until(300, 'cat /var/log/libvirt/qemu/node-01-console.log', 'BOOTED-FROM-DISK')
        # a run leaves a running machine alone
        self.assertEqual(self.play()[1], 0)
        self.assertEqual(self.redfish(system)[1]['PowerState'], 'On')

    def test_5_boot_device(self):
        # what the BMC sets stays, through runs of the role
        system = 'Systems/' + self.uuid()
        for target in ('Hdd', 'Pxe'):
            self.assertEqual(self.redfish(system, {'Boot': {'BootSourceOverrideTarget': target}}, 'PATCH')[0], 204)
            self.assertEqual(self.play()[1], 0)
            self.assertEqual(self.redfish(system)[1]['Boot']['BootSourceOverrideTarget'], target)

    def test_6_ipmi(self):
        self.settings(SETTINGS.replace('address: 192', 'ipmi: true, address: 192'))
        out, _ = self.play()
        self.assertIn('ipmi://192.0.2.31', out)
        announced = self.out('cat /etc/ofzhur/firewall.d/hypervisor.json')
        self.assertEqual([(r['proto'], r['port'], r['sources']) for r in json.loads(announced)['rules']],
                         [('tcp', 443, ['192.0.2.5/24']), ('udp', 623, ['192.0.2.5/24'])])
        self.until(30, 'ss -lun', '192.0.2.31:623')
        self.until(30, 'ss -ltn', '192.0.2.31:443')
        self.assertEqual(self.play()[1], 0)
        self.assertNotEqual(self.ipmi('power status', password='wrong-password').returncode, 0)
        self.assertIn('Chassis Power is on', self.ipmi('power status').stdout)
        self.assertEqual(self.ipmi('chassis bootdev pxe').returncode, 0)
        self.assertEqual(self.ipmi('power off').returncode, 0)
        self.until(30, 'virsh domstate node-01', 'shut off')
        # it reads the boot device of the machine as it runs: the new one from the next power cycle
        self.assertIn('Force PXE', self.ipmi('chassis bootparam get 5').stdout)
        # Redfish's order again
        system = 'Systems/' + self.uuid()
        self.assertEqual(self.redfish(system, {'Boot': {'BootSourceOverrideTarget': 'Pxe'}}, 'PATCH')[0], 204)
        self.assertEqual(self.ipmi('power on').returncode, 0)
        self.until(30, 'virsh domstate node-01', 'running')
        # it goes and comes with Redfish, whose service holds the address
        self.out('systemctl kill -s KILL ofzhur-bmc@node-01')
        time.sleep(6)
        self.until(30, 'ss -lun', '192.0.2.31:623')
        self.assertIn('Chassis Power is on', self.ipmi('power status').stdout)
        self.settings()
        self.play()
        self.assertNotIn(':623', self.out('ss -lun'))
        self.out('! test -e /etc/ofzhur/bmc/node-01/password')
        self.assertEqual(self.redfish('Systems')[0], 200)
        self.assertEqual(self.play()[1], 0)

    def test_7_change(self):
        # a new definition, for the next power cycle; the disks stay
        before = self.out('virsh domuuid node-01; virsh domiflist node-01 | grep -o "52:54:.*"; virsh domid node-01')
        self.settings(SETTINGS.replace('memory: 1024', 'memory: 1536') + '    autostart: false\n')
        self.play()
        self.assertEqual(self.out('virsh domuuid node-01; virsh domiflist node-01 | grep -o "52:54:.*"; virsh domid node-01'), before)
        self.assertIn('1572864', self.out('virsh dumpxml --inactive node-01'))
        self.assertIn('disable', self.out('virsh dominfo node-01 | grep Autostart'))
        self.assertEqual(self.play()[1], 0)

    def test_8_password(self):
        self.settings(SETTINGS.replace(SECRET, f'another-{SECRET}'))
        self.play()
        self.assertEqual(self.redfish('Systems')[0], 401)
        self.assertEqual(self.redfish('Systems', password=f'another-{SECRET}')[0], 200)
        self.assertEqual(self.play()[1], 0)

    def test_9_absent(self):
        self.settings('hypervisor_machines: [{name: node-01, state: absent}, {name: node-02, state: absent}]\n')
        self.play()
        self.assertEqual(self.out('virsh list --all --name').strip(), '')
        self.out('test -e /var/lib/libvirt/images/node-01-0.qcow2')
        self.assertNotIn(':443', self.out('ss -ltn'))
        self.assertNotIn('192.0.2.31', self.out('ip -4 address'))
        self.assertEqual(self.out('ls -d /etc/ofzhur/bmc/*/ 2>/dev/null; systemctl list-units --plain --no-legend "ofzhur-*"; true'), '')
        self.assertEqual(self.play()[1], 0)


class Ubuntu(Scenario, unittest.TestCase):
    BASE = 'ubuntu:24.04'


class Ubuntu26(Scenario, unittest.TestCase):
    BASE = 'ubuntu:26.04'


class Debian(Scenario, unittest.TestCase):
    BASE = 'debian:trixie'


if __name__ == '__main__':
    unittest.main()
