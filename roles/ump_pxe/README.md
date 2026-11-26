# ofzhur.ansible.ump_pxe

[ump](https://github.com/ofzhur/ump)'s PXE server on a host of the
fleet: ump's package from its storage, `ump pxe serve` for each site as
the service `ump-pxe@SITE`, its settings and the backend's secrets, and
HTTP and TFTP let in from the site's network alone.

```yaml
# playbooks/30-pxe.yml
- name: PXE servers
  hosts: pxe
  become: true
  roles:
    - ofzhur.ansible.ump_pxe
```

```yaml
# inventory/group_vars/pxe/ump_pxe.yml
ump_pxe_state: r2://0123456789abcdef0123456789abcdef/fleet-state/ump
ump_pxe_credentials:
  AWS_ACCESS_KEY_ID: "{{ vault_pxe_access_key_id }}"
  AWS_SECRET_ACCESS_KEY: "{{ vault_pxe_secret_access_key }}"
ump_pxe_sites:
  - name: fra1
    network: 192.0.2.0/24
    tftp: true
```

A site is one of ump's `pxe.yaml`: a private network whose DHCP server
points the machines' firmware at iPXE, and iPXE at this host
([docs/pxe.md](https://github.com/ofzhur/ump/blob/main/docs/pxe.md) of
ump). The site's `jump` there is usually this host.

## Sites

| Key | Default | |
|---|---|---|
| `name` | required | The site, as in `pxe.yaml`. |
| `network` | required | The site's network, IPv4 (`192.0.2.0/24`). The host needs an address in it. |
| `interface` | the one with the address | The host's interface on the network. |
| `http` | the address, port 8067 | Where HTTP listens, `ADDR:PORT` (`--http`). |
| `tftp` | `false` | `true`: TFTP on the address, port 69 (`--tftp`); or `ADDR:PORT`. |
| `state` | `ump_pxe_state` | The backend of the home, `UMP_STATE`: S3, R2, HTTP, Consul or Vault. |
| `credentials` | `ump_pxe_credentials` | The backend's secrets. See [Credentials](#credentials). |
| `environment` | `ump_pxe_environment` | More variables of the env file. |

For each site `SITE`:

| | |
|---|---|
| Service | `ump-pxe@SITE`, enabled and started; restarted when its env file, credentials or drop-in change |
| Env file | `/etc/ump/pxe/SITE.env`, root's, `0600`: `UMP_STATE`, `UMP_PXE_HTTP`, `UMP_PXE_TFTP`, `environment` |
| Credentials | `/etc/ump/pxe/SITE.credentials/NAME`, root's, `0600` |
| Drop-ins | `/etc/systemd/system/ump-pxe@SITE.service.d/ofzhur-ump-pxe.conf`, the same for `ump-pxe-check@SITE`: the credentials |

- A site that leaves `ump_pxe_sites` is stopped and disabled, before
  another site starts on its port, and its env file, credentials and
  drop-ins go. The role's env files are those with its first line
  (`# Managed by Ansible: ofzhur.ansible.ump_pxe. ...`): a site set up
  by hand stays as it is.
- The service reaches its backend over the network: not `file://` nor
  `ssh://`, which are for `ump pxe serve` by hand (the service's user
  reads none of the files ump writes into a directory, and has no SSH
  keys).
- `environment` holds the backend's other settings (`AWS_REGION`,
  `UMP_STATE_ENDPOINT`) and the flags the role does not set
  (`UMP_PXE_URL`, `UMP_PXE_IPXE_DIR`, `UMP_PXE_POLL`); not `UMP_STATE`,
  `UMP_PXE_SITE`, `UMP_PXE_HTTP`, `UMP_PXE_TFTP`, `UMP_PXE_DATA`,
  `UMP_PXE_CACHE`, nor a credential.
- With TFTP the distribution's iPXE binaries are installed: `ipxe`
  (Debian, Ubuntu), `ipxe-bootimgs-x86` and `ipxe-bootimgs-aarch64`
  (Fedora, RHEL).
- `systemctl start ump-pxe-check@SITE` checks a site with its settings
  (`ump pxe serve --check`).
- A network the host has no address in (on `interface`, when set),
  addresses in it on two interfaces, two sites on one port, and
  anything else wrong fail the run before any change.

## The package

ump's deb or rpm, by the host's package manager and architecture (amd64,
arm64), from `ump_pxe_storage`, as ump publishes them:

| `ump_pxe_version` | |
|---|---|
| `latest` | the release of `pkg/latest/VERSION`: upgraded once a new one is published |
| `present` | the installed package, whatever its version; the latest where there is none |
| a release, `v0.8.0` | that one, up or down |

- From `pkg/v/RELEASE/`, checked against its `SHA256SUMS` before it is
  installed.
- An upgrade restarts the running sites (the package's scripts), each
  after the transfers under way.
- Without sites the package stays as it is, neither installed nor
  removed.
- Check mode leaves the packages out, ump's and the iPXE binaries'.

## Credentials

The backend's secrets are systemd credentials of the site's units, named
like ump's variables: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
`UMP_STATE_TOKEN`, `VAULT_TOKEN`, `CONSUL_HTTP_TOKEN`, `UMP_STATE_USER`,
`UMP_STATE_PASSWORD`. `ump pxe serve` reads them from
`$CREDENTIALS_DIRECTORY`; they are never in the env file.

- Encrypted with the host's key (`systemd-creds encrypt --with-key=host`,
  systemd 250 or later), `LoadCredentialEncrypted=`: no plain text in
  `/etc`, its backups or etckeeper. Whoever reads the whole disk reads
  them. Not with the TPM, whose state a firmware update can change, and
  the server would not start.
- `ump_pxe_credentials_encrypted: false` keeps them as plain files,
  root's (`LoadCredential=`), where `systemd-creds` is missing.
- Values, plain or from a vault, go to the host on stdin alone, into no
  output and no log (`no_log`). A credential is written when it differs
  from what its file holds, decrypted; one taken out goes.
- The credential reaches the whole home on R2 and more backends: treat
  the host as one that holds the home (docs/pxe.md of ump).

## Firewall

With `ump_pxe_firewall` (the default) the sites are announced to
[ofzhur.ansible.firewall](../firewall/README.md) as `ump-pxe`: for each
site tcp to its HTTP port and, with TFTP, udp to its port, from the
site's network on the host's interface there. TFTP sends from ports of
its own; what the machines send back comes in as answers. No site, and
`ump_pxe_firewall: false`, withdraw it. The firewall applies it where it
runs, on Ubuntu and Debian. On Fedora and RHEL it does not run: open the
ports outside the collection, for the site's network alone (firewalld:
`--add-service=tftp --add-port=8067/tcp` in the site's zone).

## Variables

| Variable | Default | |
|---|---|---|
| `ump_pxe_sites` | `[]` | The sites. See [Sites](#sites). |
| `ump_pxe_state` | none | The backend of the home, `UMP_STATE`, of the sites without their own. |
| `ump_pxe_credentials` | `{}` | The backend's secrets, `{NAME: VALUE}`. See [Credentials](#credentials). |
| `ump_pxe_environment` | `{}` | More variables of the env files, `{NAME: VALUE}`. |
| `ump_pxe_credentials_encrypted` | `true` | Encrypt the credentials with the host's key. |
| `ump_pxe_version` | `latest` | `latest`, `present` or a release. See [The package](#the-package). |
| `ump_pxe_storage` | `https://ump.zhurko.de/dl` | ump's storage, an http or https URL. |
| `ump_pxe_firewall` | `true` | Announce HTTP and TFTP to `ofzhur.ansible.firewall`; `false` withdraws them. |

An unknown key or a wrong type fails the run before any change
(`meta/argument_specs.yml`, also shown by
`ansible-doc -t role ofzhur.ansible.ump_pxe`).

Platforms: Debian, Ubuntu, Fedora, RHEL, with systemd (on Fedora and
RHEL the ports opened by hand, see [Firewall](#firewall)); tested on
Ubuntu 24.04 and Debian 13. On a host of another system (FreeBSD) the
role changes nothing and says so in one line. Modules:
`ansible.builtin` only.
