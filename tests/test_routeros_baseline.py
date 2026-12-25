# Copyright (c) 2026 Oleg Zhurko <oleg@zhurko.de>
# MIT License (see LICENSE)

"""Tests of the role ofzhur.ansible.routeros_baseline.

The checks run the ansible CLI found on PATH only. The scenario also runs
Docker and the internet (apt, MikroTik's download server): RouterOS itself,
its Cloud Hosted Router in QEMU, with KVM where there is one, in a
container with a home network and its router (network namespaces), a PC at
home, from which the playbook runs, and clients at two of the lab's ports.
Without Docker it is skipped.

    python3 tests/test_routeros_baseline.py
"""

import json
import os
import re
import time
import unittest

import test_host
from test_users import CHECK_ENV, docker, have_docker

Infra = test_host.Infra

PLAYBOOK = """\
- name: Routers
  hosts: routers
  connection: local
  gather_facts: false
  serial: 1
  vars:
    routeros_apply: "{{ apply | default(false) | bool }}"
  roles:
    - ofzhur.ansible.routeros_baseline
"""

GROUPS = 'all: {children: {routers: {hosts: {spine-01: {ansible_host: 192.0.2.5}}}}}\n'

MGMT = {'name': 'mgmt', 'zone': 'MGMT', 'vlan': 10, 'address': '198.51.100.1/26', 'untagged': ['ether2', 'ether3'],
        'dhcp': {'pool': '198.51.100.40-198.51.100.60'}}
NODES = {'name': 'nodes', 'zone': 'NODES', 'vlan': 13, 'address': '198.51.100.65/26', 'tagged': ['ether2', 'ether3']}
SETTINGS = {
    'routeros_uplink': {'interface': 'ether1', 'address': '192.0.2.5/24', 'gateway': '192.0.2.1', 'dns': ['192.0.2.1']},
    'routeros_prefix': '198.51.100.0/24',
    'routeros_management_sources': ['192.0.2.0/24', '198.51.100.0/26'],
    'routeros_timezone': 'Europe/Berlin',
    'routeros_segments': [MGMT],
    'routeros_forward': [{'from': 'MGMT', 'to': 'UPLINK'}, {'from': 'UPLINK', 'to': 'MGMT'}],
    'routeros_bgp': {'asn': 65001, 'accept': ['198.51.0.0/16'], 'peers': []},
}


def lease(**kw):
    return {**MGMT, 'dhcp': {'pool': '198.51.100.40-198.51.100.60',
                             'leases': [{'name': 'pc', 'mac': '00:00:5e:00:53:01', 'address': '198.51.100.10', **kw}]}}


class Checks(unittest.TestCase):
    """The configuration renders without a router; a bad setting fails before a file is written."""

    def infra(self, settings):
        i = Infra({'inventory/groups.yml': GROUPS, 'inventory/host_vars/spine-01.yml': json.dumps(settings),
                   'playbooks/router.yml': PLAYBOOK})
        self.addCleanup(i.close)
        return i

    def render(self, changes=None):
        i = self.infra({**SETTINGS, **(changes or {})})
        r = i.run('ansible-playbook', 'playbooks/router.yml', '--tags', 'render', env=CHECK_ENV)
        path = os.path.join(i.dir, 'routeros', 'spine-01.rsc')
        if not os.path.exists(path):
            return r, None
        with open(path) as f:
            return r, f.read()

    def test_documentation(self):
        r = self.infra(SETTINGS).run('ansible-doc', '-t', 'role', 'ofzhur.ansible.routeros_baseline')
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_render(self):
        r, text = self.render()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('/ip dhcp-server network add address=198.51.100.0/26 gateway=198.51.100.1 dns-server=192.0.2.1\n', text)
        self.assertIn('/routing bgp instance add name=lab as=65001 router-id=192.0.2.5 disabled=yes\n', text)
        self.assertNotIn('masquerade', text)
        # first the wait, last what brings the segments up
        self.assertEqual(re.findall(r'^[:/].*', text, re.M)[0], ':delay 10s')
        self.assertEqual(text.splitlines()[-2:], ['/interface bridge set bridge vlan-filtering=yes', ':log info "baseline: complete"'])

    def test_variables_alone(self):
        r, text = self.render({'routeros_segments': [lease(), NODES], 'routeros_masquerade': True})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('interface=ether2 pvid=10 frame-types=admit-all ', text)
        self.assertIn('vlan-ids=13 tagged=bridge,ether2,ether3\n', text)
        self.assertIn('mac-address=00:00:5E:00:53:01 address=198.51.100.10 ', text)
        self.assertIn('action=masquerade src-address-list=OWN out-interface-list=UPLINK', text)

    def test_undefined(self):
        settings = {**SETTINGS, 'routeros_prefix': '{{ nowhere }}'}
        r, text = self.render(settings)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("'nowhere' is undefined", r.stdout + r.stderr)
        self.assertIsNone(text)

    def test_invalid(self):
        cases = {
            'no segments': ({'routeros_segments': None}, 'routeros_segments'),
            'injection': ({'routeros_identity': 'a; /user remove admin'}, 'letters, digits'),
            'uplink bridged': ({'routeros_segments': [{**MGMT, 'untagged': ['ether1']}]}, 'ether1 is the uplink'),
            'gateway': ({'routeros_uplink': {**SETTINGS['routeros_uplink'], 'gateway': '203.0.113.1'}}, 'the gateway is not in the network'),
            'prefix': ({'routeros_prefix': '198.51.100.1/24'}, '198.51.100.1/24 is no IPv4 network'),
            'outside': ({'routeros_segments': [MGMT, {**NODES, 'address': '203.0.113.1/24'}]}, 'segment nodes: address: not in routeros_prefix'),
            'overlap': ({'routeros_segments': [MGMT, {**NODES, 'address': '198.51.100.33/27'}]}, 'its network is that of'),
            'vlan twice': ({'routeros_segments': [MGMT, {**NODES, 'vlan': 10}]}, 'a vlan twice'),
            'untagged twice': ({'routeros_segments': [MGMT, {**NODES, 'tagged': [], 'untagged': ['ether3']}]}, 'ether3 is untagged in another segment'),
            'pool': ({'routeros_segments': [{**MGMT, 'dhcp': {'pool': '198.51.100.1-198.51.100.9'}}]}, 'dhcp: pool'),
            'lease in pool': ({'routeros_segments': [lease(address='198.51.100.41')]}, 'lease pc: an address of the network outside the pool'),
            'lease mac': ({'routeros_segments': [lease(mac='1')]}, 'lease pc: name or mac'),
            'zone': ({'routeros_forward': [{'from': 'MGMT', 'to': 'BMC'}]}, 'no zone BMC'),
            'rescue': ({'routeros_rescue_zone': 'UPLINK'}, 'routeros_rescue_zone: not the uplink'),
        }
        for name, (changes, message) in cases.items():
            with self.subTest(name):
                r, text = self.render(changes)
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn(message, ' '.join(r.stdout.split()))
                self.assertIsNone(text)


VERSION = '7.25.3'
SHA256 = 'ef2a64816834a4b178a7e21e2976377b3dd5c79dff4cba9d2e3deb3b0518b1d5'

DOCKERFILE = f"""\
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \\
      qemu-system-x86 qemu-utils iproute2 iptables iputils-ping dnsmasq-base isc-dhcp-client openssh-client sshpass curl ncat nmap \\
      procps ansible-core unzip ca-certificates >/dev/null
RUN curl -sSfo /chr.zip https://download.mikrotik.com/routeros/{VERSION}/chr-{VERSION}.img.zip \\
 && echo '{SHA256}  /chr.zip' | sha256sum -c - && unzip -q /chr.zip && qemu-img convert -f raw -O qcow2 /chr-{VERSION}.img /chr.qcow2
CMD ["sleep", "infinity"]
"""

LAB = """\
set -e
for b in up two three; do ip link add br$b type bridge; ip link set br$b up; done
i=0; for b in up two three two three; do i=$((i+1)); ip tuntap add tap$i mode tap; ip link set tap$i up; done
ip link set tap1 master brup; ip link set tap2 master brtwo; ip link set tap3 master brthree
for n in gateway:up home:up lab:two lab3:three; do
  ns=${n%:*}; ip netns add $ns; ip link add v$ns type veth peer name eth0 netns $ns; ip link set v$ns master br${n#*:} up
  ip -n $ns link set lo up; ip -n $ns link set eth0 up
done
ip -n gateway address add 192.0.2.1/24 dev eth0
ip -n gateway link add internet type dummy; ip -n gateway address add 203.0.113.80/32 dev internet; ip -n gateway link set internet up
ip netns exec gateway sysctl -qw net.ipv4.ip_forward=1
ip -n home address add 192.0.2.50/24 dev eth0; ip -n home route add default via 192.0.2.1
ip netns exec gateway dnsmasq --interface=eth0 --bind-interfaces --port=0 --dhcp-range=192.0.2.60,192.0.2.60 --log-dhcp --log-facility=/var/log/gateway.log
mkdir -p /www /root/.ssh; echo hello > /www/x
cd /www; for n in gateway home; do ip netns exec $n python3 -m http.server 8000 >/dev/null 2>&1 & done
ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519
N=; for i in 1 2 3 4 5; do N="$N -netdev tap,id=n$i,ifname=tap$i,script=no,downscript=no -device virtio-net-pci,netdev=n$i,mac=52:54:00:00:00:0$i"; done
qemu-system-x86_64 -m 512 -cpu max -accel kvm -accel tcg -display none -serial none -drive file=/chr.qcow2,if=virtio -daemonize $N
"""

# The playbook at a terminal, ANSWER typed at its question.
TERMINAL = """\
import os, pty, sys, threading
answer, args = sys.argv[1], sys.argv[2:]
seen, sent = b'', False
def read(fd):
    global seen, sent
    data = os.read(fd, 4096)
    seen += data
    if not sent and b'Type its name' in seen:
        sent = True
        threading.Timer(3, os.write, (fd, answer.encode() + b'\\r')).start()
    return data
sys.exit(os.waitstatus_to_exitcode(pty.spawn(['ansible-playbook', 'playbooks/router.yml', *args], read, lambda fd: b'')))
"""

# The first packet of a MAC-Telnet session; is it answered?
MAC = """\
import socket, struct, sys, time
raw = lambda s: bytes.fromhex(s.replace(':', ''))
mine, its = raw(open('/sys/class/net/eth0/address').read().strip()), raw(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'eth0\\0')
r = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x800))
r.bind(('eth0', 0))
r.settimeout(1)
s.sendto(b'\\1\\0' + mine + its + struct.pack('>HHI', 4242, 0x15, 0), ('255.255.255.255', 20561))
end, answer = time.time() + 4, 'silent'
while time.time() < end:
    try:
        p = r.recv(2000)
    except TimeoutError:
        continue
    if p[6:12] == its and p[23] == 17 and p[34:36] == struct.pack('>H', 20561):
        answer = 'answered'
print(answer)
"""


@unittest.skipUnless(have_docker(), 'Docker is not available')
class RouterOS(unittest.TestCase):
    """A router, from its factory state on, step by step."""

    NAME = 'ofzhur-test-routeros'

    @classmethod
    def setUpClass(cls):
        docker('build', '-q', '-t', cls.NAME, '-', input=DOCKERFILE)
        docker('rm', '-f', cls.NAME, check=False)
        cls.addClassCleanup(docker, 'rm', '-f', cls.NAME, check=False)
        docker('run', '-d', '--name', cls.NAME, '--privileged', cls.NAME)
        cls.sh('mkdir -p /lab/playbooks /lab/inventory/host_vars /lab/c/ansible_collections/ofzhur/ansible')
        for d in ('roles', 'galaxy.yml', 'meta'):
            docker('cp', os.path.join(test_host.ROOT, d), f'{cls.NAME}:/lab/c/ansible_collections/ofzhur/ansible/{d}')
        for path, text in (('/lab/playbooks/router.yml', PLAYBOOK), ('/lab/inventory/groups.yml', GROUPS), ('/terminal.py', TERMINAL),
                           ('/mac.py', MAC), ('/lab/ansible.cfg', '[defaults]\ninventory = inventory\ncollections_path = c\n')):
            cls.write(path, text)
        cls.sh('bash -s', input=LAB)
        cls.until(240, 'grep DHCPACK /var/log/gateway.log')
        # as the runbook has it: the key of the administrator
        old = '-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null'
        cls.until(60, 'ip netns exec home ncat -z -w2 192.0.2.60 22')
        cls.sh(f"ip netns exec home sshpass -p '' scp -q {old} /root/.ssh/id_ed25519.pub admin@192.0.2.60:key.pub")
        cls.sh(f"ip netns exec home sshpass -p '' ssh {old} admin@192.0.2.60 '/user ssh-keys import public-key-file=key.pub user=admin'")

    @classmethod
    def sh(cls, command, check=True, input=None):
        r = docker('exec', '-i', cls.NAME, 'sh', '-c', command, check=False, input=input)
        if check and r.returncode:
            raise AssertionError(f'{command}:\n{r.stdout}{r.stderr}')
        return r.stdout + r.stderr

    @classmethod
    def write(cls, path, text):
        cls.sh(f'cat > {path}', input=text)

    @classmethod
    def until(cls, seconds, command):
        end = time.monotonic() + seconds
        while docker('exec', cls.NAME, 'sh', '-c', command, check=False).returncode:
            if time.monotonic() > end:
                raise AssertionError(f'not within {seconds} s: {command}')
            time.sleep(2)

    def router(self, command):
        return self.sh(f"ip netns exec home ssh -o BatchMode=yes admin@192.0.2.5 '{command}'").replace('\r', '')

    def play(self, answer, *args, settings=SETTINGS, fails=False):
        self.write('/lab/inventory/host_vars/spine-01.yml', json.dumps(settings))
        run = f'python3 /terminal.py {answer}' if answer else 'ansible-playbook playbooks/router.yml'
        r = docker('exec', self.NAME, 'sh', '-c', f'cd /lab && ip netns exec home {run} {" ".join(args)} </dev/null', check=False)
        self.assertEqual(r.returncode != 0, fails, r.stdout + r.stderr)
        return r.stdout

    def export(self):
        return re.sub(r'^#.*\n', '', self.router('/export'), flags=re.M)

    def get(self, namespace, url):
        return self.sh(f'ip netns exec {namespace} curl -sS -m 8 {url}', check=False).strip()

    def test_1_nothing_without_a_word(self):
        first = '-e routeros_address=192.0.2.60'
        self.play(None, first)
        self.assertIn('not confirmed, nothing is applied', self.play(None, first, '-e apply=true', fails=True))
        self.assertIn('not confirmed, nothing is applied', self.play('yes', first, '-e apply=true', fails=True))
        uplink = {**SETTINGS['routeros_uplink'], 'interface': 'ether9'}
        self.assertIn('ports it does not have: ether9', self.play(None, first, fails=True, settings={**SETTINGS, 'routeros_uplink': uplink}))
        self.sh('ip netns exec home ncat -z -w2 192.0.2.60 23')

    def test_2_apply(self):
        out = self.play('spine-01', '-e routeros_address=192.0.2.60', '-e apply=true')
        self.assertIn('applied; new host key', out)
        self.assertEqual(self.sh('stat -c "%a" /lab/.routeros-backups /lab/.routeros-backups/*').split(), ['700', '600', '600'])
        self.assertEqual(self.router(':put [:len [/log find where topics~"error"]]').strip(), '0')

    def test_3_access(self):
        for namespace, address in (('home', '192.0.2.5'), ('lab', '198.51.100.1')):
            if namespace == 'lab':
                self.sh('ip netns exec lab timeout 60 dhclient -1 eth0')
            ports = re.findall(r'^(\d+)/tcp +open', self.sh(f'ip netns exec {namespace} nmap -Pn -n -T4 -p1-10000 {address}'), re.M)
            self.assertEqual(ports, ['22', '80', '8291'])
        # another source, IPv6 and the router's own prefix from outside
        self.sh('ip -n home address add 203.0.113.9/32 dev eth0; ip -n home address add 198.51.100.9/32 dev eth0')
        for source in ('203.0.113.9', '198.51.100.9'):
            self.assertIn('failed', self.sh(f'ip netns exec home ncat -s {source} -z -w3 192.0.2.5 22 || echo failed', check=False))
        self.assertIn('failed', self.sh('ip netns exec home ncat -6 -z -w3 fe80::5054:ff:fe00:1%eth0 22 || echo failed', check=False))
        self.assertEqual(self.sh('ip netns exec lab python3 /mac.py 52:54:00:00:00:02').strip(), 'answered')
        self.assertEqual(self.sh('ip netns exec home python3 /mac.py 52:54:00:00:00:01').strip(), 'silent')

    def test_4_traffic(self):
        address = re.search(r'198\.51\.100\.\d+', self.sh('ip -n lab -4 -o address show dev eth0')).group()
        self.assertTrue(40 <= int(address.rsplit('.', 1)[1]) <= 60, address)
        # the internet knows no way back but through the gateway's route
        self.assertNotEqual(self.get('lab', 'http://203.0.113.80:8000/x'), 'hello')
        self.sh('ip -n gateway route add 198.51.100.0/24 via 192.0.2.5')
        self.assertEqual(self.get('lab', 'http://203.0.113.80:8000/x'), 'hello')
        self.assertEqual(self.get('lab', 'http://192.0.2.50:8000/x'), 'hello')
        docker('exec', '-d', '-w', '/www', self.NAME, 'ip', 'netns', 'exec', 'lab', 'python3', '-m', 'http.server', '8000')
        time.sleep(2)
        self.assertEqual(self.get('home', f'http://{address}:8000/x'), 'hello')

    def test_5_again(self):
        before = self.export()
        self.play('spine-01', '-e apply=true')
        self.assertEqual(self.export(), before)

    def test_6_variables_alone(self):
        mac = self.sh('ip netns exec lab cat /sys/class/net/eth0/address').strip()
        settings = {**SETTINGS, 'routeros_segments': [lease(mac=mac), NODES], 'routeros_masquerade': True,
                    'routeros_forward': SETTINGS['routeros_forward'] + [{'from': 'NODES', 'to': 'UPLINK'}]}
        self.play('spine-01', '-e apply=true', settings=settings)
        self.sh('ip -n gateway route del 198.51.100.0/24')
        self.sh('ip netns exec lab dhclient -r eth0; ip netns exec lab timeout 60 dhclient -1 eth0')
        self.assertIn('198.51.100.10/26', self.sh('ip -n lab -4 -o address show dev eth0'))
        self.assertEqual(self.get('lab', 'http://203.0.113.80:8000/x'), 'hello')
        self.sh('ip -n lab3 link add v13 link eth0 type vlan id 13; ip -n lab3 link set v13 up;'
                'ip -n lab3 address add 198.51.100.70/26 dev v13; ip -n lab3 route add default via 198.51.100.65')
        self.assertEqual(self.get('lab3', 'http://203.0.113.80:8000/x'), 'hello')
        ping = 'ip netns exec {} ping -c 2 -W 3 {} >/dev/null && echo reached || echo dropped'
        self.assertEqual(self.sh(ping.format('home', '198.51.100.10')).strip(), 'dropped')     # no route any more
        self.assertEqual(self.sh(ping.format('lab3', '198.51.100.65')).strip(), 'reached')
        self.assertEqual(self.sh(ping.format('lab3', '198.51.100.10')).strip(), 'dropped')
        self.assertIn('failed', self.sh('ip netns exec lab3 ncat -z -w3 198.51.100.65 22 || echo failed', check=False))


if __name__ == '__main__':
    unittest.main()
