# intercert [![Go Report Card](https://goreportcard.com/badge/github.com/evenh/intercert)](https://goreportcard.com/report/github.com/evenh/intercert)

_ACME certificates (Let's Encrypt) for machines on a private network._

---
**This project is not stable yet. Contributions are welcome.**

> [!WARNING]
> Do not use intercert in production yet. An approved machine can get a certificate for each
> name in the domain allowlist.

## How it works

intercert gets certificates for machines that the ACME CA cannot reach.

1. The server runs in your network. It must have access to your DNS provider (DigitalOcean)
   and to the ACME directory (usually Let's Encrypt).
2. The domain allowlist of the server contains the domains that you control, for example
   `somecompany.io` and `other.co`.
3. A client runs on each machine that needs certificates.
4. The server gets each certificate with a DNS-01 challenge and sends it to the client.
5. The client writes the certificate and its private key to its certificate directory.
   New certificate keys are ECDSA P-384.
6. When the server renews a certificate, it sends an event to the clients that use it.
   The clients then get the new certificate.

## Server configuration

The server keeps all state in Postgres: the ACME account, the certificates, the private keys
and the locks. Many replicas can use one database. Locks in the database make sure that only
one replica gets or renews each certificate.

The server encrypts each stored value with AES-256-GCM. Make a key file:

```bash
openssl rand -base64 32 > encryption.key
chmod 600 encryption.key
```

> [!CAUTION]
> Keep a backup of the key file apart from the database backup. Without the key, the server
> cannot decrypt the stored keys and must get all certificates again.

Start the server with the database and the key file:

```bash
intercert serve --database-url 'postgres://intercert@db/intercert' --encryption-key-file encryption.key
```

You can also set `server.database-url` and `server.encryption-key-file` in
`~/.intercert/config.yaml`. The server applies the database migrations at start.

### TLS

The connection uses TLS 1.3 with P-384 key exchange (CNSA 1.0). The server gets its certificate
from one of these sources:

- **Files** (`--tls-cert-file` and `--tls-key-file`), for example a Secret from cert-manager. The
  server reads the files again every minute. If the new pair is not valid, the server keeps the
  current one.
- **CertMagic** (`--hostname`). The server gets a certificate for its own name with DNS-01. The
  name must be in the domain allowlist.

Each machine authenticates with a client certificate from the **identity CA** of the server:

- If `--identity-ca-cert-file` and `--identity-ca-key-file` are set, the server uses that CA.
- If not, the server makes an ECDSA P-384 CA at the first start. It keeps the CA in the
  database, encrypted.

The server accepts calls only from approved machines. A revoke takes effect on all replicas in
30 seconds. The gRPC health service works without a client certificate.

The client trusts the system roots. If the server certificate comes from a private CA, set
`--server-ca-file` on the client.

## Enroll a machine

Each machine has its own ECDSA P-384 key in `<storage>/identity/key.pem`. The key never leaves
the machine. The server signs an identity certificate for the key after it approves the machine.
The identity certificate is valid for 30 days. To change this time, set `--identity-lifetime`
on the server (from `1h` to `8760h`). The client renews the certificate at 2/3 of its lifetime.

The server records the hostname that the machine sent at its last enrollment. It also records
the time and the source address of the last call. Behind a load balancer, the address is
correct only if the load balancer keeps the source address.

1. Make an enrollment key on any computer:

   ```bash
   intercert keygen
   ```

2. Put the hash in the server configuration. The expiry date is optional.

   ```yaml
   server:
     policy:
       keys:
         - name: ansible-prod
           sha256: 9f2c...
           expires: 2027-06-30
   ```

3. Put the key in a file on the machine, for example from Ansible Vault.
4. Enroll the machine:

   ```bash
   intercert client enroll --host intercert.example.com --enrollment-key-file /etc/intercert/enroll.key
   ```

If the key is known, the server approves the machine at once. Without a key, the machine stays
pending, and the command waits. A second run of the command does nothing. The `client` command
also enrolls the machine if it has no valid identity.

Until the policy exists, approve a pending machine in the database:

```sql
UPDATE machines SET state = 'approved' WHERE id = '<machine ID from the client log>';
```

## Deployment diagram

```
                                                                                        
                                             LAN                                        
  +------------------------------------------------------------------------------------+
  |                                                                                    |
  |                                                                                    |
  |                                                                                    |
  |                     Server 1                                                       |
  |  +--------------------------------------------+                                    |
  |  |                                            |                                    |
  |  | my-db.somecompany.io                       |                                    |
  |  |  app1.somecompany.io   intercert (client)  |                                    |
  |  |  app2.somecompany.io                       |          +-----------------------+ |
  |  +--------------------------------------------+----------|                       | |
  |                                                          |                       | |
  |                     Server N                             |   intercert (server)  | |
  |  +--------------------------------------------+----------|                       | |
  |  |                                            |          +-----------------------+ |
  |  | redis.somecompany.io                       |           /                   |    |
  |  |    intranet.other.co   intercert (client)  |          /                    |    |
  |  |                                            |         /                     |    |
  |  +--------------------------------------------+        /                      |    |
  |                                                       /                       |    |
  +------------------------------------------------------/------------------------|----+
                                      +------------------        +----------------|-+   
                                      |                 |        |                  |   
                                      |   DNS-provider  |        |   ACME provider  |   
                                      |                 |        |                  |   
                                      +-----------------+        +------------------+                                                   
```

## Development

[AGENTS.md](AGENTS.md) gives the layout, the commands and the conventions of the project.

```bash
make test   # go test -race ./...
make lint   # golangci-lint, configuration in .golangci.yml
```

CI (`.github/workflows/ci.yml`) runs on each push and each pull request. It does these checks:
- `go vet` and the race tests.
- golangci-lint.
- A check that no package depends on Kubernetes packages.
- Builds for Linux, macOS and Windows.

## Thanks

intercert uses these projects:

- [certmagic](https://github.com/caddyserver/certmagic) gets and renews the certificates.
- [libdns](https://github.com/libdns/libdns) gives the interface to the DNS providers.
