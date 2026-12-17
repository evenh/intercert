# intercert with Docker Compose

`compose.yaml` starts the intercert server and Postgres 18 on one machine. It builds the image
from the `Dockerfile` of the repository. Use it for a small installation without Kubernetes, or
for local development.

1. Change `config.yaml`: the email, the domains and the host name of the server. The host name
   must be in a domain of the domain allowlist.
2. Make the secrets:

   ```bash
   mkdir -p secrets
   openssl rand -base64 32 > secrets/encryption.key
   openssl rand -hex 16 > secrets/postgres_password
   echo "postgres:5432:intercert:intercert:$(cat secrets/postgres_password)" > secrets/pgpass
   chmod 600 secrets/*
   echo 'DO_AUTH_TOKEN=<token of the DigitalOcean API>' > .env
   ```

3. Start the server:

   ```bash
   docker compose up -d --build
   curl -s localhost:6301/readyz
   ```

The server starts at once and gets its own certificate for the host name in the background.
When it has the certificate, `/readyz` gives 200.

> [!CAUTION]
> Keep a backup of `secrets/encryption.key` apart from the database backup. Without the key, the
> server cannot decrypt the stored keys.

The image has no shell, so the compose file has no health check for intercert. Use
`/readyz` from the host or from a load balancer.
