# Copyright (c) 2026 Oleg Zhurko <oleg@zhurko.de>
# MIT License (see LICENSE)

"""Tests of the role ofzhur.ansible.ump_pxe.

The checks run the ansible CLI found on PATH only. The scenarios also run
Docker and ump's sources: the packages of two releases, v0.0.1 and
v0.0.2, built from the ump repository that UMP_SRC names
(packaging/build.sh, for the architecture of the containers) and laid
out as ump publishes them to its storage, which a container serves over
HTTP: nothing comes from the internet. The PXE host (Ubuntu 24.04, Debian
13) runs systemd and the firewall, reached over SSH as the user ump the
way ump leaves a server; Ubuntu's image has the iPXE binaries, Debian's
has them in a repository of its own, the only one apt knows, for the
role to install. A network of its own is the site's network, with the
storage and a client on it; on a second network another client reaches
the host's address in the site's network through the host's interface
there. The site's backend is ump's HTTP backend in the storage's
container, which refuses a request without the token of the
credentials, and on a second port takes any, for a site without
credentials. Without Docker or UMP_SRC they are skipped.

    UMP_SRC=~/src/ofzhur/ump python3 tests/test_ump_pxe.py
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest

import test_host
from test_users import AS_UMP, CHECK_ENV, docker, have_docker, recap

Infra = test_host.Infra

PLAYBOOK = """\
- name: PXE servers
  hosts: pxe
  become: true
  roles:
    - ofzhur.ansible.firewall
    - ofzhur.ansible.ump_pxe
"""

# One host on this machine for the checks. Modules cannot run on it (the
# interpreter does not exist): only the checks of the control machine run.
LOCAL = """\
plugin: ofzhur.ansible.host
groups: [common, pxe]
vars:
  ansible_connection: local
  ansible_python_interpreter: /nonexistent/python
  ump_admin: ump
"""

SECRET = 'token-of-the-test-7f3a9c'

SETTINGS = """\
ump_pxe_state: http://192.0.2.9:8070
ump_pxe_credentials: {UMP_STATE_TOKEN: %s}
ump_pxe_sites:
  - name: test
    network: 192.0.2.0/24
    tftp: true
""" % SECRET


class Checks(unittest.TestCase):
    """The role resolves; a bad setting fails before the first change."""

    def infra(self, settings=SETTINGS):
        i = Infra({
            'inventory/hosts/web-01.yml': LOCAL,
            'inventory/group_vars/pxe/ump_pxe.yml': settings,
            'playbooks/pxe.yml': PLAYBOOK.replace('    - ofzhur.ansible.firewall\n', ''),
        })
        self.addCleanup(i.close)
        return i

    def run_role(self, settings, *args):
        return self.infra(settings).run('ansible-playbook', 'playbooks/pxe.yml', '--check', '-e', 'ansible_become=false',
                                        *args, env=CHECK_ENV)

    def assertRefused(self, settings, *messages, ok=3):
        r = self.run_role(settings)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        squeezed = ' '.join(r.stdout.split())
        for m in messages:
            self.assertIn(m, squeezed)
        counts = recap(r.stdout)['web-01']
        self.assertEqual((counts['ok'], counts['changed'], counts['failed']), (ok, 0, 1))

    def test_other_system(self):
        # a host whose facts say it runs another system is left as it is, with one line
        i = self.infra()
        i.write('playbooks/pxe.yml', PLAYBOOK.replace('    - ofzhur.ansible.firewall\n', '') + test_host.OTHER_SYSTEM)
        i.write('inventory/host_vars/web-01.yml', 'test_system: FreeBSD\n')
        r = i.run('ansible-playbook', 'playbooks/pxe.yml', '-e', 'ansible_become=false', env=CHECK_ENV)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('role ump_pxe: Linux only; skipped on FreeBSD', r.stdout)
        self.assertEqual(recap(r.stdout)['web-01']['changed'], 0)

    def assertPassed(self, r):
        # the checks pass; the run goes on to the host (no interpreter there)
        self.assertNotIn('ump_pxe: web-01:', r.stdout)
        failed_at = r.stdout[:r.stdout.index('fatal: [web-01]')].rsplit('TASK [', 1)[1]
        self.assertTrue(failed_at.startswith('ofzhur.ansible.ump_pxe : Look at the host]'), failed_at)

    def test_syntax(self):
        r = self.infra().run('ansible-playbook', '--syntax-check', 'playbooks/pxe.yml')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_documentation(self):
        r = self.infra().run('ansible-doc', '-t', 'role', 'ofzhur.ansible.ump_pxe')
        self.assertEqual(r.returncode, 0, r.stderr)
        for word in ('ump_pxe_sites', 'ump_pxe_credentials', 'ump_pxe_version', 'ump_pxe_storage', 'ump_pxe_firewall',
                     'ump_pxe_credentials_encrypted', 'network'):
            self.assertIn(word, re.sub(r'\x1b\[[0-9;]*m', '', r.stdout))

    def test_valid(self):
        for settings in (SETTINGS,
                         SETTINGS + 'ump_pxe_version: v0.8.0\n',
                         SETTINGS + 'ump_pxe_version: 0.8.0-3-gabc1234\n',
                         SETTINGS + 'ump_pxe_version: present\nump_pxe_firewall: false\n',
                         SETTINGS.replace('    tftp: true\n', '    tftp: "192.0.2.5:6969"\n    http: "[::]:8080"\n'
                                                            '    interface: eno2.40\n'),
                         SETTINGS.replace('    tftp: true\n', '    tftp: false\n    state: http+consul://192.0.2.9:8500/ump\n'
                                                            '    credentials: {}\n'
                                                            '    environment: {AWS_REGION: eu-central-1, UMP_PXE_POLL: 30s}\n'),
                         'ump_pxe_sites: []\n'):
            with self.subTest(settings):
                self.assertPassed(self.run_role(settings))

    def test_unknown_key(self):
        self.assertRefused(SETTINGS + '    port: 8067\n', 'ump_pxe_sites.port. Supported parameters include', ok=0)

    def test_wrong_type(self):
        cases = {
            'sites': 'ump_pxe_sites: {test: {network: 192.0.2.0/24}}\n',
            'site': 'ump_pxe_sites: [test]\n',
            'no network': 'ump_pxe_sites: [{name: test}]\n',
            'credentials': SETTINGS.replace('{UMP_STATE_TOKEN: %s}' % SECRET, '[%s]' % SECRET),
            'environment': SETTINGS + '    environment: [A=b]\n',
            'firewall': SETTINGS + 'ump_pxe_firewall: sometimes\n',
        }
        for name, settings in cases.items():
            with self.subTest(name):
                self.assertRefused(settings, 'Validation of arguments failed', ok=0)

    def test_invalid(self):
        site = SETTINGS.split('ump_pxe_sites:\n')[0] + 'ump_pxe_sites:\n  - name: test\n    network: 192.0.2.0/24\n'
        cases = {
            'name': (site.replace('name: test', 'name: Test_1'), 'site Test_1: name: a DNS label'),
            'network': (site.replace('192.0.2.0/24', '192.0.2.5/24'), 'site test: network: 192.0.2.5/24 is no IPv4 network'),
            'prefix': (site.replace('192.0.2.0/24', '10.0.0.0/7'), 'site test: network: 10.0.0.0/7 is no IPv4 network of /8 to /30'),
            'v6': (site.replace('192.0.2.0/24', '"fd00::/64"'), 'site test: network: fd00::/64 is no IPv4 network'),
            'interface': (site + '    interface: a-very-long-interface\n', 'site test: interface: 1-15 letters'),
            'http': (site + '    http: "8067"\n', 'site test: http: ADDR:PORT'),
            'http port': (site + '    http: ":65536"\n', 'site test: http: ADDR:PORT'),
            'http name': (site + '    http: "pxe.example:8067"\n', 'site test: http: ADDR:PORT'),
            'tftp': (site + '    tftp: "on"\n', 'site test: tftp: true, false or ADDR:PORT'),
            'no state': (site.replace('ump_pxe_state: http://192.0.2.9:8070\n', ''), 'site test: state: no URL of a backend'),
            'state': (site + '    state: /srv/backend\n', 'site test: state: no URL of a backend'),
            'file state': (site + '    state: file:///srv/backend\n',
                           'site test: state: file:// is no backend for the service: s3, r2, http, https, consul or vault'),
            'ssh state': (site.replace('http://192.0.2.9:8070', 'ssh://ump@192.0.2.9/srv/backend'),
                          'site test: state: ssh:// is no backend for the service'),
            'credential': (site.replace('UMP_STATE_TOKEN', 'AWS_SESSION_TOKEN'),
                           'ump_pxe_credentials: AWS_SESSION_TOKEN: not one of AWS_ACCESS_KEY_ID'),
            'empty credential': (site + '    credentials: {VAULT_TOKEN: ""}\n', 'site test: credentials: VAULT_TOKEN is empty'),
            'secret in env': (site + 'ump_pxe_environment: {AWS_SECRET_ACCESS_KEY: x}\n',
                              'ump_pxe_environment: AWS_SECRET_ACCESS_KEY is a secret: a credential'),
            'role\'s': (site + '    environment: {UMP_PXE_HTTP: ":8067"}\n', "site test: environment: UMP_PXE_HTTP is the role's"),
            'env name': (site + '    environment: {"A-B": x}\n', 'site test: environment: A-B is no variable name'),
            'env value': (site + '    environment: {AWS_REGION: "a\\nb"}\n', 'site test: environment: AWS_REGION: one line of text'),
            'twice': (site + '  - name: test\n    network: 192.0.2.0/24\n', 'site test: twice in ump_pxe_sites'),
            'version': (site + 'ump_pxe_version: "1.2"\n', 'ump_pxe_version: latest, present or a release'),
            'storage': (site + 'ump_pxe_storage: ftp://example.com/dl\n', 'ump_pxe_storage: an http or https URL'),
            'file storage': (site + 'ump_pxe_storage: file:///srv/dl\n', 'ump_pxe_storage: an http or https URL'),
        }
        for name, (settings, message) in cases.items():
            with self.subTest(name):
                self.assertRefused(settings, f'ump_pxe: web-01: {message}')

    def test_never_logged(self):
        # the credentials' values in no output, also verbose and refused
        for settings in (SETTINGS, SETTINGS + '    tftp: "on"\n'):
            r = self.run_role(settings, '-vvv')
            self.assertNotIn(SECRET, r.stdout + r.stderr)


# --- Docker -------------------------------------------------------------------

# systemd as PID 1, sshd as the image enables it; nftables, python3-apt and
# the iPXE binaries ahead, or these in the image's repository, so that
# nothing comes from the internet
DOCKERFILE = """\
FROM {base}
RUN apt-get update \\
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \\
      systemd systemd-sysv openssh-server python3 python3-apt sudo iproute2 nftables {packages} \\
{repository} && rm -rf /var/lib/apt/lists/* \\
 && useradd -m -s /bin/bash ump \\
 && echo 'ump ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-ump-ump && chmod 440 /etc/sudoers.d/90-ump-ump
CMD ["/sbin/init"]
"""

# The iPXE binaries not installed but in a repository of the image's own,
# the only one apt knows
REPOSITORY = """\
 && mkdir /var/local/repo && cd /var/local/repo && apt-get download ipxe \\
 && apt-ftparchive packages . > Packages && apt-ftparchive release . > /tmp/Release && mv /tmp/Release . && cd / \\
 && rm -f /etc/apt/sources.list /etc/apt/sources.list.d/* \\
 && echo 'deb [trusted=yes] file:/var/local/repo ./' > /etc/apt/sources.list.d/local.list \\
"""

HOST = """\
plugin: ofzhur.ansible.host
groups: [common, pxe]
vars:
  ansible_host: 127.0.0.1
  ansible_port: {port}
  ump_admin: ump
  ansible_ssh_private_key_file: {dir}/ump
  ansible_ssh_common_args: -o UserKnownHostsFile={dir}/known_hosts -o IdentitiesOnly=yes
"""

# The site's backend, a directory in the storage's container: the home's
# configuration and pxe.yaml, which ump config pxe apply renders into the
# sites.
BACKEND = """\
mkdir -p /var/lib/backend
printf 'staging:\\n  image: http://{storage}:8000/rescue\\n' > /var/lib/backend/config.yaml
printf 'sites:\\n  test:\\n    description: the role test\\n  lab:\\n    description: the role test\\n'\\
'machines:\\n  web-07:\\n    site: test\\n    mac: 0c:c4:7a:aa:bb:01\\n    arch: amd64\\n' > /var/lib/backend/pxe.yaml
"""

# ump's HTTP backend (internal/backend/http.go of ump) over the directory
# argv[1] on port argv[2]: with argv[3], for the bearer tokens of that
# file alone.
BACKEND_SERVER = """\
import hashlib, http.server, json, os, sys, threading
root, port = sys.argv[1], int(sys.argv[2])
tokens = open(sys.argv[3]).read().split() if len(sys.argv) > 3 else None
locks, mutex = {}, threading.Lock()
version = lambda data: hashlib.sha256(data).hexdigest()[:16]


class Backend(http.server.BaseHTTPRequestHandler):
    def answer(self, code, body=b'', etag=None):
        self.send_response(code)
        if etag:
            self.send_header('ETag', '"%s"' % etag)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def serve(self):
        body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
        if tokens is not None and self.headers.get('Authorization') not in ['Bearer ' + t for t in tokens]:
            return self.answer(401)
        name, _, query = self.path.partition('?')
        name = name.strip('/')
        key = query.partition('key=')[2]
        with mutex:
            if self.command == 'LOCK':
                if key in locks:
                    return self.answer(423, locks[key])
                locks[key] = body
                return self.answer(200)
            if self.command == 'UNLOCK':
                locks.pop(key, None)
                return self.answer(204)
            if query == 'locks':
                return self.answer(200, b'[' + b','.join(locks.values()) + b']')
            if query == 'list':
                files = []
                for d, _, names in os.walk(root):
                    for n in names:
                        with open(os.path.join(d, n), 'rb') as f:
                            files.append({'path': os.path.relpath(os.path.join(d, n), root), 'version': version(f.read())})
                return self.answer(200, json.dumps(files).encode())
            if not name or '..' in name.split('/'):
                return self.answer(400)
            path = os.path.join(root, name)
            current = open(path, 'rb').read() if os.path.isfile(path) else None
            if self.command == 'GET':
                return self.answer(200, current, version(current)) if current is not None else self.answer(404)
            if self.command == 'PUT':
                match = self.headers.get('If-Match')
                if (self.headers.get('If-None-Match') == '*' and current is not None
                        or match and (current is None or match != '"%s"' % version(current))):
                    return self.answer(412)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path + '.tmp', 'wb') as f:
                    f.write(body)
                os.replace(path + '.tmp', path)
                return self.answer(200, etag=version(body))
            if self.command == 'DELETE':
                if current is not None:
                    os.remove(path)
                return self.answer(204)
        self.answer(405)

    do_GET = do_PUT = do_DELETE = do_LOCK = do_UNLOCK = serve

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(('', port), Backend).serve_forever()
"""

# The backend's answer to a request without a token, its HTTP status.
ANSWER = """\
import urllib.error, urllib.request
try:
    print(urllib.request.urlopen('http://{address}:{port}/?list', timeout=3).status)
except urllib.error.HTTPError as e:
    print(e.code)
"""

# A file over TFTP as a machine fetches it, each block acknowledged: its
# size, its sha256, and whether every block came from a port of the
# server's own.
TFTP = """\
import hashlib, socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
s.sendto(b'\\x00\\x01' + b'{file}' + b'\\x00octet\\x00', ('{address}', 69))
data, block, ports = b'', 1, set()
while True:
    packet, peer = s.recvfrom(1024)
    opcode, number = struct.unpack('!HH', packet[:4])
    assert opcode == 3, packet
    if number == block:
        data += packet[4:]
        block += 1
    s.sendto(struct.pack('!HH', 4, number), peer)
    ports.add(peer[1])
    if len(packet) < 516:
        break
print(len(data), hashlib.sha256(data).hexdigest(), 69 not in ports)
"""

CONNECTS = "import socket; socket.create_connection(('{address}', {port}), timeout=3)"

FETCH = "import urllib.request; print(urllib.request.urlopen('http://{address}:8067/boot.ipxe', timeout=5).read().decode())"

BUILT = {}
WORK = []


def architecture():
    machine = docker('info', '--format', '{{.Architecture}}').stdout.strip()
    return {'x86_64': 'amd64', 'amd64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}[machine]


def packages():
    """The packages of v0.0.1 and v0.0.2 from UMP_SRC, built once: {release: directory}."""
    if not BUILT:
        source = os.environ['UMP_SRC']
        with open(os.path.join(source, 'Makefile')) as f:
            nfpm = re.search(r'^NFPM_VERSION \?= (\S+)$', f.read(), re.M).group(1)
        WORK.append(tempfile.mkdtemp(prefix='ofzhur-test-ump-pxe-'))
        built = {}
        for release in ('v0.0.1', 'v0.0.2'):
            out = built[release] = os.path.join(WORK[-1], release)
            r = subprocess.run([os.path.join(source, 'packaging', 'build.sh')], cwd=source, capture_output=True, text=True,
                               env={**os.environ, 'OUT': out, 'VERSION': release, 'ARCHS': architecture(),
                                    'NFPM_VERSION': nfpm})
            if r.returncode:
                raise AssertionError(f'packaging/build.sh {release} failed:\n{r.stdout}{r.stderr}')
        BUILT.update(built)
    return BUILT


def tearDownModule():
    for work in WORK:
        shutil.rmtree(work, ignore_errors=True)


def publish(root, latest):
    """The storage as ump's images/upload.sh writes it: pkg/v/RELEASE/, and pkg/latest/ under names without the version."""
    for release, out in packages().items():
        shutil.copytree(out, os.path.join(root, 'pkg', 'v', release), dirs_exist_ok=True)
    d = os.path.join(root, 'pkg', 'latest')
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    sums = []
    with open(os.path.join(packages()[latest], 'SHA256SUMS')) as f:
        for line in f:
            digest, name = line.split()
            short = 'ump-' + name.rsplit('_', 1)[1] if name.endswith('.deb') else 'ump-' + name.rsplit('.', 2)[1] + '.rpm'
            shutil.copy(os.path.join(packages()[latest], name), os.path.join(d, short))
            sums.append(f'{digest}  {short}\n')
    with open(os.path.join(d, 'SHA256SUMS'), 'w') as f:
        f.writelines(sums)
    shutil.copy(os.path.join(packages()[latest], 'VERSION'), d)


class Scenario:
    """A PXE host of the fleet, its sites set up, changed, upgraded and taken out, step by step."""

    BASE = None
    IPXE = True  # the iPXE binaries installed in the image, else in its repository alone

    @classmethod
    def setUpClass(cls):
        if not have_docker():
            raise unittest.SkipTest('Docker is not available')
        if not os.environ.get('UMP_SRC'):
            raise unittest.SkipTest('UMP_SRC does not name the ump repository')
        packages()
        tag = cls.BASE.replace(':', '-')
        image = f'ofzhur-test-ump-pxe:{tag}'
        docker('build', '-q', '-t', image, '-', input=DOCKERFILE.format(
            base=cls.BASE, packages='ipxe' if cls.IPXE else 'apt-utils', repository='' if cls.IPXE else REPOSITORY))

        cls.infra = Infra({'playbooks/pxe.yml': PLAYBOOK})
        cls.addClassCleanup(cls.infra.close)
        d = cls.infra.dir
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'ump@test', '-f', f'{d}/ump'], check=True)
        with open(f'{d}/ump.pub') as f:
            key = f.read().strip()

        prefix = f'ofzhur-test-ump-pxe-{tag}'
        cls.names = {n: f'{prefix}-{n}' for n in ('pxe', 'storage', 'client', 'outside')}
        cls.networks = {n: f'{prefix}-{n}' for n in ('site', 'other')}
        for name in cls.names.values():
            docker('rm', '-f', name, check=False)
        for network in cls.networks.values():
            docker('network', 'rm', network, check=False)
            docker('network', 'create', network)
            cls.addClassCleanup(docker, 'network', 'rm', network, check=False)
        for name in cls.names.values():
            cls.addClassCleanup(docker, 'rm', '-f', name, check=False)
        docker('run', '-d', '--name', cls.names['pxe'], '--hostname', 'pxe-01', '--privileged', '--cgroupns=private',
               '--tmpfs', '/run', '--tmpfs', '/run/lock', '-p', '127.0.0.1::22', image)
        docker('network', 'connect', cls.networks['site'], cls.names['pxe'])
        docker('network', 'connect', cls.networks['other'], cls.names['pxe'])
        docker('exec', '-i', cls.names['pxe'], 'sh', '-c',
               'install -d -m 700 -o ump -g ump /home/ump/.ssh && cat > /home/ump/.ssh/authorized_keys'
               ' && chown ump:ump /home/ump/.ssh/authorized_keys && chmod 600 /home/ump/.ssh/authorized_keys',
               input=key + '\n')
        docker('run', '-d', '--name', cls.names['storage'], '--network', cls.networks['site'], image,
               'python3', '-m', 'http.server', '8000', '--bind', '0.0.0.0', '--directory', '/srv')
        docker('run', '-d', '--name', cls.names['client'], '--network', cls.networks['site'], image, 'sleep', 'infinity')
        docker('run', '-d', '--name', cls.names['outside'], '--network', cls.networks['other'], '--cap-add', 'NET_ADMIN',
               image, 'sleep', 'infinity')

        cls.cidr = json.loads(docker('network', 'inspect', cls.networks['site']).stdout)[0]['IPAM']['Config'][0]['Subnet']
        cls.address = {n: cls.ip(n, 'site') for n in ('pxe', 'storage', 'client')}
        cls.interface = cls.out_of('pxe', f"ip -o -4 address show | awk '$4 ~ /^{cls.address['pxe']}\\// {{print $2}}'").strip()
        # outside reaches the host's address in the site's network through the host's interface in its own
        cls.out_of('outside', f"ip route add {cls.address['pxe']}/32 via {cls.ip('pxe', 'other')}")
        # the backend in the storage's container: on 8070 for the credentials' tokens, on 8071 for anyone
        storage = cls.names['storage']
        cls.out_of('storage', BACKEND.format(storage=cls.address['storage']))
        docker('exec', '-i', storage, 'sh', '-c', 'cat > /usr/local/bin/backend.py', input=BACKEND_SERVER)
        docker('exec', '-i', storage, 'sh', '-c', 'umask 077 && cat > /var/lib/backend.tokens',
               input=f'{SECRET}\nsecond-{SECRET}\n')
        docker('exec', '-d', storage, 'python3', '/usr/local/bin/backend.py', '/var/lib/backend', '8070', '/var/lib/backend.tokens')
        docker('exec', '-d', storage, 'python3', '/usr/local/bin/backend.py', '/var/lib/backend', '8071')
        for _ in range(30):
            answers = [docker('exec', '-i', cls.names['pxe'], 'python3', '-', check=False,
                              input=ANSWER.format(address=cls.address['storage'], port=port)).stdout.strip()
                       for port in (8070, 8071)]
            if answers == ['401', '200']:
                break
            time.sleep(1)
        else:
            raise AssertionError(f'the backend answers {answers} without a token, not 401 and 200')
        # the sites rendered into it from an operator's ump, as ump config pxe apply does
        deb = [f for f in os.listdir(packages()['v0.0.1']) if f.endswith('.deb')][0]
        docker('cp', os.path.join(packages()['v0.0.1'], deb), f'{cls.names["pxe"]}:/var/tmp/{deb}')
        cls.out_of('pxe', f'dpkg -x /var/tmp/{deb} /var/tmp/operator && UMP_STATE={cls.backend(anyone=True)} UMP_NO_UPDATE_CHECK=1'
                          f' /var/tmp/operator/usr/bin/ump config pxe apply'
                          f' && rm -rf /var/tmp/{deb} /var/tmp/operator /root/.cache/ump /root/.config/ump')
        # systemd moves a service's credentials into place under /run, which Docker's tmpfs keeps private
        cls.out_of('pxe', 'mount --make-shared /run')
        cls.storage = tempfile.mkdtemp(prefix='ofzhur-test-ump-pxe-')
        cls.addClassCleanup(shutil.rmtree, cls.storage)
        cls.latest('v0.0.1')

        port = docker('port', cls.names['pxe'], '22/tcp').stdout.split()[0].rsplit(':', 1)[1]
        cls.infra.write('inventory/hosts/pxe-01.yml', HOST.format(port=port, dir=d))
        for _ in range(60):
            r = cls.infra.run('ansible', 'all', '-m', 'ansible.builtin.ping', *AS_UMP)
            if r.returncode == 0:
                break
            time.sleep(1)
        else:
            raise AssertionError(f'the PXE host is not reachable over SSH:\n{r.stdout}{r.stderr}')

    @classmethod
    def backend(cls, anyone=False):
        """The backend's URL: for the credentials' tokens, or for anyone."""
        return f'http://{cls.address["storage"]}:{8071 if anyone else 8070}'

    @classmethod
    def ip(cls, name, network):
        networks = json.loads(docker('inspect', '-f', '{{json .NetworkSettings.Networks}}', cls.names[name]).stdout)
        return networks[cls.networks[network]]['IPAddress']

    @classmethod
    def out_of(cls, name, command):
        r = docker('exec', cls.names[name], 'sh', '-c', command, check=False)
        if r.returncode:
            raise AssertionError(f'{command}: {r.stdout}{r.stderr}')
        return r.stdout

    @classmethod
    def latest(cls, release):
        """The storage with release as the latest."""
        publish(os.path.join(cls.storage, 'dl'), release)
        cls.out_of('storage', 'rm -rf /srv/dl')
        docker('cp', os.path.join(cls.storage, 'dl'), f'{cls.names["storage"]}:/srv/dl')
        cls.out_of('storage', 'chmod -R a+rX /srv/dl')

    def settings(self, extra='', sites=None, secret=SECRET, environment='{UMP_PXE_POLL: 1s}'):
        sites = sites if sites is not None else f"""\
  - name: test
    network: {self.cidr}
    tftp: true
"""
        self.infra.write('inventory/group_vars/pxe/ump_pxe.yml', f"""\
ump_pxe_storage: http://{self.address['storage']}:8000/dl
ump_pxe_state: {self.backend()}
ump_pxe_credentials: {{UMP_STATE_TOKEN: {secret}}}
ump_pxe_environment: {environment}
ump_pxe_sites:{' []' if sites == '' else ''}
{sites}{extra}""")

    def play(self, *args):
        r = self.infra.run('ansible-playbook', 'playbooks/pxe.yml', *AS_UMP, '-v', *args)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        # the credentials in no output, nor in the host's journal, where modules log their arguments
        self.assertNotIn(SECRET, r.stdout + r.stderr)
        self.assertEqual(self.sh('pxe', f'journalctl -b --no-pager | grep -c {SECRET}').stdout, '0\n')
        return recap(r.stdout)['pxe-01']

    def assertUnchanged(self):
        self.assertEqual(self.play()['changed'], 0)

    def sh(self, name, command):
        return docker('exec', self.names[name], 'sh', '-c', command, check=False)

    def out(self, command, name='pxe'):
        r = self.sh(name, command)
        self.assertEqual(r.returncode, 0, f'{command}: {r.stdout}{r.stderr}')
        return r.stdout

    def exists(self, path):
        return self.sh('pxe', f'test -e {path}').returncode == 0

    def version(self):
        return self.out("dpkg-query -W -f '${Version}' ump")

    def invocation(self, site='test'):
        return self.out(f'systemctl show -p InvocationID --value ump-pxe@{site}.service').strip()

    def wait(self, what, check, tries=30):
        for _ in range(tries):
            if check():
                return
            time.sleep(1)
        self.fail(f'{what}:\n' + self.out('journalctl -b --no-pager -n 30 -u "ump-pxe*" || true'))

    def status(self, release, site='test'):
        return self.sh('storage', f'grep -qs \'"version": "{release}"\' /var/lib/backend/.pxe/{site}/status/*.json').returncode == 0

    def credential(self, site='test'):
        """The credential as the server sees it, in its own mount namespace."""
        return self.out(f'nsenter -m -t $(systemctl show -p MainPID --value ump-pxe@{site}.service)'
                        f' cat /run/credentials/ump-pxe@{site}.service/UMP_STATE_TOKEN')

    def announcement(self):
        r = self.sh('pxe', 'cat /etc/ofzhur/firewall.d/ump-pxe.json')
        return json.loads(r.stdout) if r.returncode == 0 else None

    def rule(self, proto, port, site):
        return {'proto': proto, 'port': port, 'sources': [self.cidr], 'interface': self.interface,
                'comment': f'{"http" if proto == "tcp" else "tftp"} {site}'}

    def connects(self, name, port):
        return self.sh(name, 'python3 -c "' + CONNECTS.format(address=self.address['pxe'], port=port) + '"').returncode == 0

    def boots(self):
        r = self.sh('client', 'python3 -c "' + FETCH.format(address=self.address['pxe']) + '"')
        return r.returncode == 0 and r.stdout.startswith('#!ipxe')

    def tftp(self, file='undionly.kpxe'):
        r = docker('exec', '-i', self.names['client'], 'python3', '-', check=False,
                   input=TFTP.format(file=file, address=self.address['pxe']))
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.split()

    def lab(self):
        """The site lab, on the site's network too, without TFTP, with a backend of its own that needs no credentials."""
        return f'  - name: lab\n    network: {self.cidr}\n    state: {self.backend(anyone=True)}\n    credentials: {{}}\n'

    def assertServes(self, site='test', tftp=True, secret=SECRET, encrypted=True):
        """The site's files, its unit enabled and running with them, reached from the site's network alone."""
        env = (f'# Managed by Ansible: ofzhur.ansible.ump_pxe. Changes here are overwritten.\n'
               f'# The settings of ump-pxe@{site} and its check, ump-pxe-check@{site},\n'
               '# which systemd reads (docs/pxe.md of ump); the backend\'s secrets are\n'
               '# their credentials.\n'
               f'UMP_STATE={self.backend()}\n'
               f'UMP_PXE_HTTP={self.address["pxe"]}:8067\n'
               + (f'UMP_PXE_TFTP={self.address["pxe"]}:69\n' if tftp else '')
               + 'UMP_PXE_POLL=1s\n')
        self.assertEqual(self.out(f'cat /etc/ump/pxe/{site}.env'), env)
        self.assertEqual(self.out(f'stat -c "%a %U" /etc/ump/pxe/{site}.env'), '600 root\n')
        path = f'/etc/ump/pxe/{site}.credentials/UMP_STATE_TOKEN'
        self.assertEqual(self.out(f'stat -c "%a %U" /etc/ump/pxe/{site}.credentials {path}'), '700 root\n600 root\n')
        if encrypted:
            self.assertNotEqual(self.sh('pxe', f'grep -q {secret} {path}').returncode, 0)
            self.assertEqual(self.out(f'systemd-creds decrypt --name=UMP_STATE_TOKEN {path} -'), secret)
        else:
            self.assertEqual(self.out(f'cat {path}'), secret)
        for unit in ('ump-pxe', 'ump-pxe-check'):
            self.assertEqual(self.out(f'grep -v "^#" /etc/systemd/system/{unit}@{site}.service.d/ofzhur-ump-pxe.conf'),
                             f'[Service]\nLoadCredential{"Encrypted" if encrypted else ""}=UMP_STATE_TOKEN:{path}\n')
        self.assertEqual(self.out(f'systemctl is-enabled ump-pxe@{site}; systemctl is-active ump-pxe@{site}'),
                         'enabled\nactive\n')
        self.assertEqual(self.credential(site), secret)
        rules = [self.rule('tcp', 8067, site)] + ([self.rule('udp', 69, site)] if tftp else [])
        self.assertEqual(self.announcement(), {'name': 'ump-pxe', 'rules': rules})
        table = self.out('nft list chain inet ofzhur input')
        self.assertIn(f'iifname "{self.interface}" ip saddr {self.cidr} tcp dport 8067 accept comment "ump-pxe: http {site}"',
                      table)
        self.assertEqual(f'udp dport 69 accept comment "ump-pxe: tftp {site}"' in table, tftp)
        self.wait('boot.ipxe from the site\'s network', self.boots)
        if tftp:
            # undionly.kpxe whole, from a port of the server's own, the acknowledgements let in as answers
            size, digest = self.out('stat -c %s /usr/lib/ipxe/undionly.kpxe && sha256sum /usr/lib/ipxe/undionly.kpxe').split()[:2]
            self.assertEqual(self.tftp(), [size, digest, 'True'])
        # from elsewhere, through the host's other interface: SSH alone
        self.assertTrue(self.connects('outside', 22))
        self.assertFalse(self.connects('outside', 8067))

    def test_01_check(self):
        self.settings()
        r = self.infra.run('ansible-playbook', 'playbooks/pxe.yml', '--check', *AS_UMP)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertGreater(recap(r.stdout)['pxe-01']['changed'], 0)
        for path in ('/usr/bin/ump', '/etc/ump/pxe/test.env', '/etc/ump/pxe/test.credentials',
                     '/etc/ofzhur/firewall.d/ump-pxe.json', '/etc/systemd/system/ump-pxe@test.service.d'):
            self.assertFalse(self.exists(path), path)
        self.assertEqual(self.exists('/usr/lib/ipxe/undionly.kpxe'), self.IPXE)

    def test_02_install(self):
        self.settings()
        self.assertGreater(self.play()['changed'], 0)
        self.assertEqual(self.version(), '0.0.1')
        # the iPXE binaries, from the image's repository where they were not installed
        self.assertEqual(self.out("dpkg-query -W -f '${Status}' ipxe"), 'install ok installed')
        self.assertServes()
        # the server reads the site with the credential's token and reports to the backend
        self.wait('the status of ump-pxe@test: v0.0.1', lambda: self.status('v0.0.1'))

    def test_03_again(self):
        self.settings()
        self.assertUnchanged()

    def test_04_change(self):
        # a new credential alone: written and the site restarted with it, nothing else changed
        before = self.invocation()
        self.settings(secret='second-' + SECRET)
        self.assertEqual(self.play()['changed'], 2)
        self.assertNotEqual(self.invocation(), before)
        self.assertEqual(self.credential(), 'second-' + SECRET)
        self.assertUnchanged()
        # new settings alone, one quoted for systemd: restarted with them
        before = self.invocation()
        self.settings(secret='second-' + SECRET, environment="{UMP_PXE_POLL: 2s, UMP_TEST_NOTE: 'a \"b\" $c \\d `e`'}")
        self.assertEqual(self.play()['changed'], 2)
        self.assertNotEqual(self.invocation(), before)
        self.assertEqual(self.credential(), 'second-' + SECRET)
        self.assertIn('UMP_PXE_POLL=2s\nUMP_TEST_NOTE="a \\"b\\" \\$c \\\\d \\`e\\`"\n', self.out('cat /etc/ump/pxe/test.env'))
        environ = self.out('tr "\\0" "\\n" < /proc/$(systemctl show -p MainPID --value ump-pxe@test.service)/environ')
        self.assertIn('\nUMP_TEST_NOTE=a "b" $c \\d `e`\n', environ)
        self.assertUnchanged()
        self.settings()
        self.play()
        self.assertServes()

    def test_05_latest(self):
        # a new release: the package upgraded, the site restarted by it
        before = self.invocation()
        self.latest('v0.0.2')
        self.settings()
        self.assertGreater(self.play()['changed'], 0)
        self.assertEqual(self.version(), '0.0.2')
        self.assertNotEqual(self.invocation(), before)
        self.wait('the status of ump-pxe@test: v0.0.2', lambda: self.status('v0.0.2'))
        self.assertUnchanged()

    def test_06_pinned(self):
        # a release, older than the latest: installed; present keeps it
        self.settings(extra='ump_pxe_version: v0.0.1\n')
        self.assertGreater(self.play()['changed'], 0)
        self.assertEqual(self.version(), '0.0.1')
        self.wait('the status of ump-pxe@test: v0.0.1', lambda: self.status('v0.0.1'))
        self.assertUnchanged()
        self.settings(extra='ump_pxe_version: present\n')
        self.assertUnchanged()
        self.assertEqual(self.version(), '0.0.1')
        self.assertServes()

    def test_07_plain(self):
        # plain credentials, then encrypted again
        self.settings(extra='ump_pxe_credentials_encrypted: false\n')
        self.assertGreater(self.play()['changed'], 0)
        self.assertServes(encrypted=False)
        self.assertUnchanged()
        self.settings()
        self.assertGreater(self.play()['changed'], 0)
        self.assertServes()

    def test_08_sites(self):
        # the site test taken out, lab in, on its port, without TFTP and credentials; a site of a person's stays
        self.out('install -m 0600 /dev/null /etc/ump/pxe/hand.env && echo UMP_STATE=file:///srv/hand > /etc/ump/pxe/hand.env'
                 ' && mkdir -p /etc/systemd/system/ump-pxe@test.service.d'
                 ' && touch /etc/systemd/system/ump-pxe@test.service.d/override.conf')
        self.settings(sites=self.lab())
        self.assertGreater(self.play()['changed'], 0)
        self.assertEqual(self.out('systemctl is-enabled ump-pxe@test; systemctl is-active ump-pxe@test; true'),
                         'disabled\ninactive\n')
        for path in ('/etc/ump/pxe/test.env', '/etc/ump/pxe/test.credentials',
                     '/etc/systemd/system/ump-pxe-check@test.service.d',
                     '/etc/systemd/system/ump-pxe@test.service.d/ofzhur-ump-pxe.conf'):
            self.assertFalse(self.exists(path), path)
        self.assertTrue(self.exists('/etc/systemd/system/ump-pxe@test.service.d/override.conf'))
        self.assertEqual(self.out('cat /etc/ump/pxe/hand.env'), 'UMP_STATE=file:///srv/hand\n')
        self.assertFalse(self.exists('/etc/ump/pxe/lab.credentials'))
        self.assertFalse(self.exists('/etc/systemd/system/ump-pxe@lab.service.d'))
        self.assertEqual(self.out('systemctl is-enabled ump-pxe@lab; systemctl is-active ump-pxe@lab'), 'enabled\nactive\n')
        self.wait('the status of ump-pxe@lab', lambda: self.status('v' + self.version(), 'lab'))
        self.assertEqual(self.announcement()['rules'], [self.rule('tcp', 8067, 'lab')])
        self.wait('boot.ipxe from the site\'s network', self.boots)
        self.assertFalse(self.connects('outside', 8067))
        self.assertUnchanged()

    def test_09_without_the_firewall(self):
        self.settings(sites=self.lab(), extra='ump_pxe_firewall: false\n')
        self.assertGreater(self.play()['changed'], 0)
        self.assertIsNone(self.announcement())
        self.assertNotIn('ump-pxe', self.out('nft list chain inet ofzhur input'))
        self.assertUnchanged()

    def test_10_none(self):
        # no site: taken out, nothing announced; the package stays
        installed = self.version()
        self.settings(sites='')
        self.assertGreater(self.play()['changed'], 0)
        self.assertEqual(self.out('systemctl is-enabled ump-pxe@lab; systemctl is-active ump-pxe@lab; true'),
                         'disabled\ninactive\n')
        self.assertEqual(self.out('ls /etc/ump/pxe'), 'hand.env\n')
        self.assertFalse(self.exists('/etc/systemd/system/ump-pxe@lab.service.d'))
        self.assertIsNone(self.announcement())
        self.assertNotIn('ump-pxe', self.out('nft list chain inet ofzhur input'))
        self.assertEqual(self.version(), installed)
        self.assertUnchanged()

    def test_11_refused(self):
        # a network the host is not in, two sites on one port: refused before any change
        cases = {
            '203.0.113.0/24': (f'  - name: test\n    network: 203.0.113.0/24\n',
                               'site test: pxe-01 has no address in 203.0.113.0/24'),
            'interface': (f'  - name: test\n    network: {self.cidr}\n    interface: eth9\n',
                          f'site test: eth9 has no address in {self.cidr}'),
            'one port': (f'  - name: test\n    network: {self.cidr}\n  - name: lab\n    network: {self.cidr}\n',
                         f'sites test and lab: tcp on {self.address["pxe"]}:8067 and {self.address["pxe"]}:8067'),
        }
        for name, (sites, message) in cases.items():
            with self.subTest(name):
                self.settings(sites=sites)
                r = self.infra.run('ansible-playbook', 'playbooks/pxe.yml', *AS_UMP)
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn(f'ump_pxe: pxe-01: {message}', ' '.join(r.stdout.split()))
                self.assertEqual(recap(r.stdout)['pxe-01']['changed'], 0)


class Ubuntu(Scenario, unittest.TestCase):
    BASE = 'ubuntu:24.04'


class Debian(Scenario, unittest.TestCase):
    BASE = 'debian:trixie'
    IPXE = False


if __name__ == '__main__':
    unittest.main()
