# The client on Linux with systemd

The intercert client can run as a systemd service. The service starts at boot, gets the
certificates, writes them to the outputs and runs the hooks. The release has a `.deb` package and
an `.rpm` package for amd64. Each package has the binary, the unit and an example
configuration. For arm64, use the archive and copy [the unit](../hack/packaging/intercert.service).
To install with Ansible, see [ansible.md](ansible.md).

## What you need

- A Linux machine with systemd, and root access.
- An enrollment key. An administrator makes it in the web UI (Keys) or with
  `intercert admin key-create`. A policy rule must allow the key. Otherwise an administrator
  must approve the machine.
- Outbound access to port 6300 of the intercert server.

## 1. Install the package

Get the package from the release page.

```bash
sudo apt install ./intercert_<version>_linux_amd64.deb     # Debian and Ubuntu
sudo dnf install ./intercert_<version>_linux_amd64.rpm     # Fedora, RHEL and Rocky
```

The package installs these files:

| File | Contents |
|---|---|
| `/usr/bin/intercert` | The binary. |
| `/usr/lib/systemd/system/intercert.service` | The unit. It runs the client as the user `intercert`. |
| `/etc/intercert/config.yaml` | An example configuration. The group is `intercert` and the mode is `0640`. An upgrade does not change it. |
| `/etc/ssl/intercert/` | The default directory for the certificates. The owner is `intercert`. |
| `/var/lib/intercert/` | The directory of the identity of the machine. The owner is `intercert` and the mode is `0700`. |
| `/usr/lib/sysusers.d/intercert.conf`, `/usr/lib/tmpfiles.d/intercert.conf` | They make the user and the directories. |
| `/usr/share/polkit-1/rules.d/50-intercert.rules` | The rule that lets the user reload web server units. |

Use `apt` or `dnf`, not `rpm -i`. The release signs the files with cosign, and the rpm packages
have no rpm signature, so `rpm -i` refuses them.

The package makes the system user `intercert`. It does not enable or start the service, because
the service needs your configuration first. If you do not use a package, make the user, copy
[the unit](../hack/packaging/intercert.service) to `/etc/systemd/system`, and put the binary in
`/usr/bin`. Make `/etc/intercert` with the owner `root`, the group `intercert` and the mode `0750`.

## 2. Write the configuration

Edit `/etc/intercert/config.yaml`. The unit makes the directory `/var/lib/intercert` for the
identity of the machine, so set it as the storage directory. The default storage is below the home
directory of the user, which is not a good place for a service.

```yaml
client:
  host: intercert.example.com
  storage: /var/lib/intercert
  enrollment-key-file: /etc/intercert/enroll.key
  certificates:
    - name: www.example.com
      outputs:
        - type: pem
          cert: /etc/ssl/intercert/www.example.com.crt
          key: /etc/ssl/intercert/www.example.com.key
          mode: "0640"
          # group: www-data   # The group of the web server. See "The user of the service".
      hooks:
        - command: ["systemctl", "reload", "nginx"]
      check: 127.0.0.1:443
```

For nginx, Apache and HAProxy, see [webservers.md](webservers.md). Write the enrollment key to
the file, without a line break at the end. The service reads it as the user `intercert`:

```bash
sudo install -m 0640 -o root -g intercert /dev/null /etc/intercert/enroll.key
printf '%s' '<the enrollment key>' | sudo tee /etc/intercert/enroll.key >/dev/null
```

## 3. Enroll the machine and start the service

```bash
sudo -u intercert intercert client enroll --config /etc/intercert/config.yaml
sudo systemctl enable --now intercert
```

If a rule allows the key, the machine is approved at once. Otherwise the command waits until an
administrator approves the machine in the web UI. The client keeps its identity in
`/var/lib/intercert`. After the enrollment, remove the key file if you do not need it again.
The step `enroll` is optional, because the service also enrolls. The command shows the result in
your terminal. Run it as the user `intercert`. If you run it as root, root owns the identity in
`/var/lib/intercert`, and the service cannot read it.

## 4. Make sure that it works

```bash
systemctl status intercert                      # Active: active (running)
journalctl -u intercert -f                      # The log of the client.
ls -l /etc/ssl/intercert/
```

The page of the machine in the web UI shows each certificate as `current` when the check address
serves the new certificate. Add `debug: true` at the top level of the configuration for more
detail. After a change of the configuration, run `sudo systemctl restart intercert`.

## The user of the service

The client runs as the user `intercert`, not as root. The unit also limits the service: the file
system is read-only except `/var/lib/intercert` and `/etc/ssl/intercert`, the service has no
capabilities, and it cannot get new privileges. The client needs two more things: write access to
the directories of the outputs, and a way to reload the web server.

### Give the web server access to the files

The client writes the files as `intercert`. The web server must read them. The default directory
`/etc/ssl/intercert` has the owner `intercert` and the mode `0755`, so any user can open it. The
file mode protects the key. Follow these steps for each web server:

1. In the configuration, set `mode: "0640"` and `group` on the output, for example
   `group: www-data`. The group is `nginx` or `apache` on RHEL, and `haproxy` for HAProxy.
2. Add a drop-in with `sudo systemctl edit intercert`. It lets the client join the group. The
   client can set the group of a file to a group that it is a member of. Without the drop-in, the
   client does not start, and the log says that the user is not a member of the group.
3. Restart the service.

```ini
[Service]
SupplementaryGroups=www-data
```

For a directory other than `/etc/ssl/intercert`, for example `/etc/haproxy/certs`, also make the
directory with the owner `intercert`, and add it to `ReadWritePaths` in the same drop-in:

```bash
sudo install -d -o intercert -g haproxy -m 0750 /etc/haproxy/certs
```

```ini
[Service]
SupplementaryGroups=haproxy
ReadWritePaths=/etc/haproxy/certs
```

HAProxy reads one file, so use the `pem-bundle` output with `group: haproxy`.

### Let a hook reload the web server

An unprivileged user cannot run `systemctl reload`. The package has a polkit rule that lets the
user `intercert` reload `nginx.service`, `apache2.service`, `httpd.service` and
`haproxy.service`. The rule gives no other access. It is in
`/usr/share/polkit-1/rules.d/50-intercert.rules`. The machine must have polkit. Polkit reads a new
rule file at once.

For another unit, or if you did not install the package, write a rule in
`/etc/polkit-1/rules.d`. The rule for the package is the example. Copy
[the rule](../hack/packaging/polkit.rules) and change the list of units.

The hooks `nginx -t`, `apachectl configtest` and `haproxy -c` in [webservers.md](webservers.md)
need access to the configuration and to the log files of the web server. The user `intercert` has
none. Remove these hooks. The nginx unit on Debian and Ubuntu tests the configuration before each
reload, and a bad configuration keeps the old certificate in use. If your unit does not test it,
add an `ExecReload` line with the test to a drop-in of the web server unit.

### Run as root

If a hook must run as root, use a drop-in. It removes the limits that stop a root service. Add
the capabilities that your hooks need to `CapabilityBoundingSet`. On the next start, systemd
changes the owner of `/var/lib/intercert` to root.

```ini
[Service]
User=root
Group=root
ProtectSystem=no
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER
```

## Update and remove

An upgrade of the package replaces the binary and restarts the service if it runs. The package
keeps your configuration. If you edit the unit, use `systemctl edit`, so that an upgrade does not
replace your change.

```bash
sudo apt remove intercert        # or: sudo dnf remove intercert
```

A removal stops and disables the service. It keeps the user `intercert` and `/var/lib/intercert`,
so that a new install uses the same identity. It also keeps `/etc/intercert/config.yaml`. The
exception is an rpm removal of a file that you did not change. To remove the machine completely,
remove both directories and delete the machine in the web UI.

## Problems

| Problem | Action |
|---|---|
| The service does not start, and `systemctl status` shows `ConditionPathExists` | The file `/etc/intercert/config.yaml` does not exist. Write the configuration. |
| The service stops at once | Read `journalctl -u intercert`. The usual causes are a wrong `host`, an enrollment key that is not valid, or a configuration that has an unknown key. |
| The log shows that the machine is pending | An administrator must approve the machine in the web UI. The client asks again by itself. |
| A new machine shows in the web UI after each reinstall | The client made a new key, because `client.storage` is not `/var/lib/intercert`. Set it and enroll again. |
| The log shows `permission denied` for a certificate file | The client cannot write to the output directory. Make the directory with the owner `intercert` and add it to `ReadWritePaths`. |
| A web server cannot read the key | The group of the key file is not the group of the web server. Set `group` and `mode: "0640"` on the output. |
| The log says that the user of the client is not a member of the group | The configuration has a `group` that the service cannot use. Add `SupplementaryGroups` in a drop-in, and restart the service. The command `sudo -u intercert intercert client enroll` does not need the group. |
| The hook fails with `Interactive authentication required` | The polkit rule does not allow the unit. The package rule allows only the units in its list. Add your unit to the rule, and make sure that the hook uses the verb `reload`. |
| The log shows that the storage directory has another owner | A run of `intercert client enroll` as root made the identity. Run `sudo chown -R intercert:intercert /var/lib/intercert`. |
| The client did not get a change at once | Run `sudo systemctl reload intercert`. The client then asks for all certificates now and starts the retries again. An administrator can also run `intercert admin reconcile <machine ID>`. |
| The service stopped with "the identity expired" | The client could not renew its identity before it expired, for example after a long outage. The service starts again and enrolls again with the same key. An administrator must approve the machine if the policy does not. |
| A hook fails | The log has the first 1024 bytes of the output of the hook. The client tries again after 1 second, with a delay that doubles up to 1 hour, until the hook succeeds. |
