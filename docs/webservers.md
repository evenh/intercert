# Certificates for nginx, Apache and HAProxy

This page gives the configuration of the intercert client for three web servers on Linux. Each
server loads the new certificate without a restart. Connections that are open keep the old
certificate. New connections get the new one.

## How a hot reload works

1. The server of intercert renews the certificate and sends an event to the client.
2. The client writes the new files. It writes each file to a temporary file and then renames it, so a web server never reads half a file.
   The `pem` output renames the key first and then the certificate. A web server that starts between
   the two renames can read a key and a certificate that do not match. If the web server reads one
   file, use the `pem-bundle` output.
3. The client runs the hooks of the name, in order. A hook tells the web server to load the files again.
4. If a hook fails, the client does not run the next hooks. It tries again after 1 second,
   with a delay that doubles up to 1 hour, and runs all hooks again until they succeed. After the
   retry period, only the reconcile (each hour by default) tries again.

| Server | Hook | What the server does |
|---|---|---|
| nginx | `nginx -t`, then `systemctl reload nginx` | Starts new worker processes with the new certificate. The old workers finish their requests. |
| Apache | `apachectl configtest`, then `systemctl reload apache2` | A graceful restart: each child finishes its request, then loads the new certificate. |
| HAProxy | `systemctl reload haproxy`, or [haproxy-hot-update.sh](hooks/haproxy-hot-update.sh) | A reload starts a new process and hands over the sockets. The runtime API changes the certificate in the running process. |

The test before the reload keeps a bad configuration out of the running server. If the test
fails, the reload does not run, and the old certificate stays in use. The `check` address of
each name makes the client connect to the server after the hooks. The page of the machine in the
web UI then shows `current` if the server serves the new certificate, and `outdated` if it does
not.

If you install the client with the Ansible role (see [ansible.md](ansible.md)), it runs as root.
The hooks can then reload the services. The master process of each web server also runs as root
when it reads the certificate files, so the default mode `0600` of the output files is enough. If
your server reads the files as another user, set `group` and `mode: "0640"`.

The `.deb` and `.rpm` packages run the client as the user `intercert`. In this case, the web
server needs read access to the files. The package has a polkit rule for the reload hooks. The
hooks `nginx -t`, `apachectl configtest` and `haproxy -c` do not work for this user. See
[systemd.md](systemd.md).

## nginx

```yaml
client:
  server: intercert.example.com:6300
  certificates:
    - name: www.example.com
      outputs:
        - type: pem
          cert: /etc/nginx/tls/www.crt   # The chain: the certificate and the intermediates.
          key: /etc/nginx/tls/www.key
      hooks:
        - command: ["/usr/sbin/nginx", "-t"]
        - command: ["/usr/bin/systemctl", "reload", "nginx"]
      check: 127.0.0.1:443
```

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name www.example.com;

    ssl_certificate     /etc/nginx/tls/www.crt;
    ssl_certificate_key /etc/nginx/tls/www.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
}
```

`http2 on;` needs nginx 1.25.1 or later. For an older version, write `listen 443 ssl http2;`.

## Apache

```yaml
client:
  server: intercert.example.com:6300
  certificates:
    - name: www.example.com
      outputs:
        - type: pem
          cert: /etc/apache2/tls/www.crt  # The chain: the certificate and the intermediates.
          key: /etc/apache2/tls/www.key
      hooks:
        - command: ["/usr/sbin/apachectl", "configtest"]
        - command: ["/usr/bin/systemctl", "reload", "apache2"]  # The service is httpd on RHEL.
      check: 127.0.0.1:443
```

```apache
<VirtualHost *:443>
    ServerName www.example.com

    SSLEngine on
    # SSLCertificateFile can have the intermediates after the certificate (Apache 2.4.8 and later).
    SSLCertificateFile    /etc/apache2/tls/www.crt
    SSLCertificateKeyFile /etc/apache2/tls/www.key
    SSLProtocol           -all +TLSv1.2 +TLSv1.3
</VirtualHost>
```

On RHEL, Fedora and Rocky, the program is `/usr/sbin/httpd`, the service is `httpd`, and the
default paths are under `/etc/pki/tls`. Use `["/usr/sbin/httpd", "-t"]` for the test.

## HAProxy

HAProxy needs the key and the chain in one file. Use the `pem-bundle` output.

```yaml
client:
  server: intercert.example.com:6300
  certificates:
    - name: www.example.com
      outputs:
        - type: pem-bundle
          path: /etc/haproxy/certs/www.example.com.pem
      hooks:
        - command: ["/usr/sbin/haproxy", "-c", "-f", "/etc/haproxy/haproxy.cfg"]
        - command: ["/usr/bin/systemctl", "reload", "haproxy"]
      check: 127.0.0.1:443
```

```haproxy
global
    stats socket /run/haproxy/admin.sock mode 660 level admin

frontend https
    bind :443 ssl crt /etc/haproxy/certs/ alpn h2,http/1.1
    default_backend app
```

With `crt` and a directory, HAProxy loads each `.pem` file in it. A new name gets a new file,
and a reload makes HAProxy load it.

### Without a reload

A reload starts a new HAProxy process. This is safe, but a busy proxy with many long
connections can keep the old process for a long time. The runtime API changes the certificate in
the running process. Use [haproxy-hot-update.sh](hooks/haproxy-hot-update.sh) as the hook:

```yaml
      hooks:
        - command: ["/usr/local/bin/haproxy-hot-update.sh"]
```

The script needs `socat`, and the stats socket needs `level admin`. It uses the variable
`INTERCERT_BUNDLE_PATH` of the client. The runtime API can only change a certificate that
HAProxy has loaded. Thus reload HAProxy once for a new name, and use the script for the renewals.
The file on disk is always the new certificate, so a later reload loads the same certificate.

## Make sure that it works

1. Run `intercert client --config /etc/intercert/config.yaml` and look at the log. The client logs each new certificate and the start of each hook.
2. Show the certificate that the server serves:

   ```bash
   openssl s_client -connect 127.0.0.1:443 -servername www.example.com </dev/null 2>/dev/null |
     openssl x509 -noout -serial -enddate
   ```

3. In the web UI, open the page of the machine. The state of the name must be `current`.
4. To test a renewal, use **Renew now** on the page of the machine, or `intercert admin renew www.example.com`. The serial number in step 2 changes in a few seconds.
