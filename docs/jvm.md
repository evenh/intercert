# The client with Java servers

The `pkcs12` output writes a PKCS #12 keystore that Java 11 and later reads without a
conversion. Spring Boot can use PEM files instead. This page shows the setup for Spring Boot, Ktor and Tomcat, and how each server
gets a renewed certificate.

## The keystore

| Property | Value |
|---|---|
| Entries | One `PrivateKeyEntry` with the leaf certificate and the full chain. Java servers send the chain from this entry. |
| Alias | `1`. go-pkcs12 cannot set a friendlyName on the key, so Java gives the entry the alias `1`. |
| Password | The keystore password and the key password are the same. They come from `password_file`. |
| Encryption | PBES2 with PBKDF2-HMAC-SHA-256 and AES-256-CBC, and an HMAC-SHA-256 MAC. Java 11.0.12 and later reads it. |

The `password_file` is required, and the file must not be empty. Java cannot use a key entry
without a password. Use a password with high entropy, for example from `openssl rand -hex 16`.
Do not use `legacy: true` for Java. It is for Windows Server 2016 only.

```yaml
client:
  certificates:
    - name: app.example.com
      outputs:
        - type: pkcs12
          path: /etc/ssl/intercert/app.p12
          password_file: /etc/intercert/app.pass
          mode: "0640"
          group: app        # The group of the Java service, so that it can read the file.
```

The Java service must read the keystore and the password. Give the password file the same
group and the mode `0640`. For the other output fields, see "Client outputs and hooks" in the
[README](../README.md#client-outputs-and-hooks). For the client keys, see
[configuration.md](configuration.md).

## Spring Boot 3.2 and later

Spring Boot reads PEM files directly. Use the `pem` output and a PEM SSL bundle with
`reload-on-update`. Spring Boot watches the files and loads the new certificate. No keystore,
no password and no hook are necessary.

```yaml
client:
  certificates:
    - name: app.example.com
      outputs:
        - type: pem
          cert: /etc/ssl/intercert/app.crt   # The leaf certificate and the chain.
          key: /etc/ssl/intercert/app.key
          mode: "0640"
          group: app
```

```yaml
spring:
  ssl:
    bundle:
      pem:
        web:
          reload-on-update: true
          keystore:
            certificate: file:/etc/ssl/intercert/app.crt
            private-key: file:/etc/ssl/intercert/app.key
server:
  port: 8443
  ssl:
    bundle: web
```

The client writes the certificate and the key one after the other. Spring Boot waits for a quiet
period (`spring.ssl.bundle.watch.file.quiet-period`, default 10 seconds) before it reloads, so it
does not read a certificate with the old key.

Spring Boot 3.1 has SSL bundles without `reload-on-update`. With 3.1, use a hook that restarts
the service, as for Ktor. The `pkcs12` output with a `jks` bundle and `type: PKCS12` also works.

## Ktor

Ktor reads the keystore one time at the start. It does not load a new keystore at run time.
Load the keystore with `KeyStore.getInstance("PKCS12")` and give it to `sslConnector`:

```kotlin
val password = File("/etc/intercert/app.pass").readText().trim().toCharArray()
val keyStore = KeyStore.getInstance("PKCS12").apply {
    File("/etc/ssl/intercert/app.p12").inputStream().use { load(it, password) }
}

embeddedServer(Netty, configure = {
    sslConnector(
        keyStore = keyStore,
        keyAlias = "1",
        keyStorePassword = { password },
        privateKeyPassword = { password },
    ) { port = 8443 }
}, module = Application::module).start(wait = true)
```

To use a renewed certificate, add a hook that restarts the service. A restart stops the
connections for a short time. intercert renews a certificate about each 60 days.

```yaml
      hooks:
        - command: ["systemctl", "restart", "app"]               # Linux
        # - command: ["powershell.exe", "-NoProfile", "-Command", "Restart-Service app"]   # Windows
```

On Linux, the client runs as the user `intercert`. The polkit rule of the package allows only
`reload` of web server units. Add a rule that allows `restart` of your unit, in
`/etc/polkit-1/rules.d/60-intercert-app.rules`:

```js
polkit.addRule(function(action, subject) {
    if (subject.user == "intercert" &&
        action.id == "org.freedesktop.systemd1.manage-units" &&
        action.lookup("verb") == "restart" &&
        action.lookup("unit") == "app.service") {
        return polkit.Result.YES;
    }
});
```

See [systemd.md](systemd.md) for the polkit rule of the package.

## Tomcat 9 and 10

Set the keystore in the `SSLHostConfig` of the connector in `server.xml`:

```xml
<Connector port="8443" protocol="org.apache.coyote.http11.Http11NioProtocol" SSLEnabled="true">
  <SSLHostConfig>
    <Certificate certificateKeystoreFile="/etc/ssl/intercert/app.p12"
                 certificateKeystoreType="PKCS12"
                 certificateKeystorePassword="${intercert.keystore.password}"
                 certificateKeyAlias="1"/>
  </SSLHostConfig>
</Connector>
```

Put `intercert.keystore.password=<password>` in `conf/catalina.properties`. Give that file the
mode `0640` and the group of Tomcat. Tomcat uses the keystore password for the key also.

Tomcat does not watch the keystore. Use one of these hooks:

- **No restart.** [docs/hooks/tomcat-ssl-reload.sh](hooks/tomcat-ssl-reload.sh) calls the
  `sslReload` command of the Manager. Tomcat reads the keystore again and keeps the connections.
  The Manager needs a user with the role `manager-script`. Keep the Manager on the loopback
  address. The script reads the credentials from a netrc file, not from the command line.
- **Restart.** Use `["systemctl", "restart", "tomcat"]` and a polkit rule, as for Ktor.

```yaml
      hooks:
        - command: ["/usr/local/lib/intercert/tomcat-ssl-reload.sh"]
          timeout: 30s
```

## Make sure that the keystore is correct

Run keytool on the output. The password comes from the environment, not from the command line.

```bash
STOREPASS="$(cat /etc/intercert/app.pass)" \
  keytool -list -v -storetype PKCS12 -keystore /etc/ssl/intercert/app.p12 -storepass:env STOREPASS
```

The output must show one entry, `Alias name: 1`, `Entry type: PrivateKeyEntry` and a
`Certificate chain length` of 2 or more. Add a `check` address to the certificate, so that the
client also makes sure that the server presents the new certificate. See "Certificate checks" in
the [README](../README.md#certificate-checks).
