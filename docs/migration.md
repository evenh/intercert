# Move a site from a manual certificate to intercert

This page tells how to replace a certificate that you buy and install by hand with a certificate
from intercert. The method has a shadow phase, a switch and a rollback. The old certificate stays
in service until the new one is proven. No step needs an outage.

The steps are the same for each platform. The platform pages give the details:
[webservers.md](webservers.md) (nginx, Apache, HAProxy), [windows.md](windows.md) (IIS) and
[jvm.md](jvm.md) (Tomcat, Spring Boot, Ktor).

## 1. Before you start

Make sure that each item is true. Do not start the pilot if one item is false.

| Item | How to make sure |
|---|---|
| The server runs and `/readyz` gives 200. | See [deployment.md](deployment.md). |
| The name is in the domain allowlist (`server.domains`). | See [configuration.md](configuration.md). |
| A policy rule allows the name, or an administrator will approve it. | `intercert admin policy` |
| The DNS provider works. | Order one test certificate for a name that no site uses. |
| The CA account works. For DigiCert, set `server.eab-key-id` and `server.eab-mac-key-file`. | See "A commercial CA with External Account Binding" in [configuration.md](configuration.md). |
| The CAA records of the domain allow the CA. | Ask the DNS owner. |
| You can sign in as an administrator. | `intercert admin whoami` |
| An enrollment key exists for the pilot machine. | `intercert admin keys` |
| Monitoring is ready. | See [monitoring.md](monitoring.md) and [zabbix.md](zabbix.md). |

## 2. Make the inventory

1. List each manual certificate: the name, the machine, the platform, the owner and the expiry date.
2. Put the expiry date of the old certificate in a calendar. The old certificate is your rollback.
3. Choose a pilot site. Choose a site with low traffic, a test or internal name, and one machine.
4. Start more than 30 days before the old certificate expires. You need time for the first renewal.

| Name | Machine | Platform | Owner | Old expiry | Wave |
|---|---|---|---|---|---|
| `www.example.com` | `web-01` | nginx | Web team | 2027-03-01 | Pilot |

To show the expiry date of a certificate that a server presents now, use:

```bash
openssl s_client -connect www.example.com:443 -servername www.example.com </dev/null 2>/dev/null |
  openssl x509 -noout -serial -enddate -issuer
```

## 3. Shadow mode

In shadow mode, the client writes the new certificate to new paths. No hook runs. The live site
still uses the old certificate. Shadow mode cannot break the site.

1. Install the client. On Linux, see [systemd.md](systemd.md). On Windows, see "Install with the MSI" in [windows.md](windows.md).
2. Write the client configuration. Use new paths. Do not use the paths of the old certificate.

   nginx, Apache or HAProxy (Linux). The packaged client can write only to `/etc/ssl/intercert`:

   ```yaml
   client:
     host: intercert.example.com
     storage: /var/lib/intercert
     enrollment-key-file: /etc/intercert/enroll.key
     certificates:
       - name: www.example.com
         outputs:
           - type: pem
             cert: /etc/ssl/intercert/www.crt
             key: /etc/ssl/intercert/www.key
   ```

   IIS (Windows). The MSI writes the connection part of the configuration. Add the certificates to
   `C:\ProgramData\intercert\config.yaml`. The `windows-store` output only adds the certificate to
   the store. It does not change a binding:

   ```yaml
   client:
     certificates:
       - name: www.example.com
         outputs:
           - type: windows-store
             store: My
   ```

   Tomcat, Ktor (`pkcs12`):

   ```yaml
   client:
     storage: /var/lib/intercert
     certificates:
       - name: app.example.com
         outputs:
           - type: pkcs12
             path: /etc/ssl/intercert/app.p12
             password_file: /etc/intercert/app.pass
   ```

   For Spring Boot, use the `pem` output with the paths of the nginx example.
3. Enroll the machine. On Linux, run the command as the user `intercert`, not as root. If root
   runs it, the service cannot read the identity. On Windows, the service enrolls the machine when it starts. To see the result, read
   `C:\ProgramData\intercert\data\client.log`.

   ```bash
   sudo -u intercert intercert client enroll --config /etc/intercert/config.yaml
   ```
4. If no rule allows the machine, approve it. Get the machine ID from the list.

   ```bash
   intercert admin machines
   intercert admin approve <machine ID> www.example.com
   ```
5. Start the service. On Linux, run `sudo systemctl enable --now intercert`. On Windows, run `Restart-Service intercert`. Wait for the log line
   about the new certificate.
6. Make sure that the certificate arrived:

   ```bash
   intercert admin certificates
   ```

   The line of the name must show a serial number and the status `current`. The state of the name on
   the page of the machine in the web UI must be `delivered`.
7. Inspect the files and compare them with the live certificate:

   | Platform | Command |
   |---|---|
   | Linux, `pem` | `openssl x509 -in /etc/ssl/intercert/www.crt -noout -subject -issuer -serial -enddate -ext subjectAltName` |
   | Windows | `Get-ChildItem Cert:\LocalMachine\My \| Where-Object Subject -like '*www.example.com*' \| Format-List Subject,Issuer,NotAfter,Thumbprint` |
   | Java | `STOREPASS="$(cat /etc/intercert/app.pass)" keytool -list -v -storetype PKCS12 -keystore /etc/ssl/intercert/app.p12 -storepass:env STOREPASS` |

   The names (SAN) must be the same as the names of the old certificate. The chain must have the
   intermediates. The old certificate must still be the one that the site presents.

## 4. Switch

Do the switch in a maintenance window, or at a time of low traffic. Before you change a path, copy the old
files and note the old thumbprint or serial number. See the rollback section.

1. Change the configuration of the client. Use the paths of the live site, add the hooks and add a `check` address.
2. Restart the client. On Linux, run `systemctl restart intercert`. On Windows, run `Restart-Service intercert`.
   The client reads the configuration at start, then writes the files and runs the hooks.
3. Make sure that the site presents the new certificate.

| Platform | Change |
|---|---|
| nginx | Set `cert` and `key` to the paths of `ssl_certificate` and `ssl_certificate_key`. Add the hooks `nginx -t` and `systemctl reload nginx`. |
| Apache | Set the paths of `SSLCertificateFile` and `SSLCertificateKeyFile`. Add the hooks `apachectl configtest` and `systemctl reload apache2`. |
| HAProxy | Use the `pem-bundle` output with the path of the `crt` file. Add the hooks `haproxy -c` and `systemctl reload haproxy`. |
| IIS | Keep the `windows-store` output. Add the hook `bind-iis.ps1` with the site name. See [windows.md](windows.md). |
| Tomcat | Set the `pkcs12` path to the keystore of the connector. Add the hook `tomcat-ssl-reload.sh`. |
| Spring Boot 3.2 and later | Set the `pem` paths to the paths of the SSL bundle. Set `reload-on-update: true`. No hook. |
| Ktor | Set the `pkcs12` path to the keystore. Add a hook that restarts the service. |

The full examples are in [webservers.md](webservers.md), [windows.md](windows.md) and [jvm.md](jvm.md).
An example for nginx:

```yaml
      outputs:
        - type: pem
          cert: /etc/nginx/tls/www.crt
          key: /etc/nginx/tls/www.key
      hooks:
        - command: ["/usr/sbin/nginx", "-t"]
        - command: ["/usr/bin/systemctl", "reload", "nginx"]
      check: 127.0.0.1:443
```

If the old files have the same paths, the client replaces them. Copy them first.

Make sure that the site presents the new certificate:

```bash
intercert admin check www.example.com
openssl s_client -connect www.example.com:443 -servername www.example.com </dev/null 2>/dev/null |
  openssl x509 -noout -serial -issuer -enddate
```

If the server cannot reach the host, run `intercert admin check www.example.com --machine <machine ID>`.
The serial number must be the serial number in `intercert admin certificates`. The page of the
machine must show `current`.

## 5. Rollback

Keep the old certificate and its key until after the first automatic renewal. Store them
offline and with a restricted access list. Do not delete the order at the vendor yet.

If the site fails after the switch, do these steps. The rollback takes a few minutes.

| Platform | Rollback |
|---|---|
| nginx, Apache | Stop the client. Copy the old files to the live paths. Run the test command, then reload the web server. |
| HAProxy | Stop the client. Copy the old `.pem` file to the `crt` path. Reload HAProxy. |
| IIS | Stop the service `intercert`. Bind the old thumbprint again: `$b = Get-WebBinding -Name 'Default Web Site' -Protocol https; $b.AddSslCertificate('<old thumbprint>', 'My')`. The old certificate must still be in the store. |
| Tomcat, Ktor | Stop the client. Copy the old keystore to the live path. Restart the service, or run the reload hook by hand. |
| Spring Boot | Stop the client. Copy the old PEM files to the live paths. Spring Boot reloads them. |

After a rollback, set the client paths back to the shadow paths and remove the hooks. Find the cause. Then do the
switch again. If you stop the client, make sure that it does not run again after a restart. On Linux, run
`systemctl disable --now intercert`. On Windows, run `Set-Service intercert -StartupType Disabled`,
then `Stop-Service intercert`. To start it again, enable the service and start it.

## 6. After the first renewal

The server renews a certificate when about one third of its lifetime is left. The first renewal proves the full path:
the CA, the DNS challenge, the delivery and the hooks.

1. Wait for the first renewal. To test it earlier, run `intercert admin renew www.example.com`.
   This renewal is an ACME order and the CA counts it.
2. Make sure that the serial number at the site changed and that the status is `current`.
3. Remove the old certificate and key from the machine, from the password manager and from the backups.
4. Cancel the renewal and the order at the vendor. Revoke the old certificate if your policy requires it.
5. Remove the shadow files that the client no longer uses.
6. Update the inventory: set the wave to done and the source to intercert.
7. Add the machine to monitoring. The Zabbix template reads the client metrics. See [zabbix.md](zabbix.md).
   For the alerts of the server, see [monitoring.md](monitoring.md).

## 7. Scale out

After the pilot, move the other sites in waves. Use the same inventory.

1. Make one enrollment key for each group of machines. Give the key a use limit and an expiry date.

   ```bash
   intercert admin key-create web-wave2 --max-uses 12 --expires 2027-02-28
   ```

   The server shows the key once. Store it in your secret store. If the machines are fewer than the
   limit, the key stays valid for the rest. Delete the key after the wave: `intercert admin key-delete web-wave2`.
2. Add a rule for the group, so that no administrator must approve each machine:

   ```bash
   intercert admin rule-add --action allow --name '*.shop.example.com' --key web-wave2 --comment "Wave 2"
   ```

   Keep a `manual` rule for sensitive names. See "Policy" in the [README](../README.md#policy).
3. Install the client on the machines with Ansible. See [ansible.md](ansible.md).
4. For Windows, use the MSI. See "Install with the MSI" in [windows.md](windows.md).
5. For each machine, do sections 3 to 6 again. Do not switch all machines at the same time.

| Wave | Content | Exit criterion |
|---|---|---|
| Pilot | One site with low risk | First renewal done |
| 2 | Sites of the same platform as the pilot | No rollback in 2 weeks |
| 3 | Sites with high traffic or with a hook that is new | Each hook tested in shadow mode |
