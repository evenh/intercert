# Zabbix

The template `hack/zabbix/intercert_client.yaml` monitors the intercert client with Zabbix 7.0.
It works with Zabbix agent and Zabbix agent 2, on Linux and on Windows.

The template is for the client only. The server runs in Kubernetes or on another platform, and
Prometheus monitors it. Read [monitoring.md](monitoring.md).

## How the template works

The client serves Prometheus metrics on a loopback address. The Zabbix agent on the same machine
reads `/metrics` with one item, `web.page.get`. All other items are dependent items. They get
their values from this text with preprocessing, so the agent reads the page only once for each
interval.

`web.page.get` gives the HTTP headers and the body. The `Prometheus pattern` and the
`Prometheus to JSON` steps cannot read the headers. Thus the master item has a regular
expression step first. The step keeps only the text after the first empty line, which is the
body.

The template does not use an HTTP agent item. An HTTP agent item runs on the Zabbix server or the
proxy, and these cannot connect to a loopback address on the machine. The agent item also needs
no open port on the machine.

## Enable the metrics of the client

1. Set `client.metrics-addr` in the configuration of the client:

   ```yaml
   client:
     metrics-addr: 127.0.0.1:6302
   ```

2. Restart the client.
3. On the machine, make sure that the metrics are available:

   ```bash
   curl -s http://127.0.0.1:6302/metrics | grep intercert_client
   ```

Use the loopback address. The metrics have the DNS names of the machine, and the agent reads them
locally. If the port is already in use, use another port and change `{$INTERCERT.METRICS.URL}`.

## Import the template

1. In the Zabbix frontend, go to **Data collection > Templates**.
2. Click **Import** and select `hack/zabbix/intercert_client.yaml`.
3. Click **Import**.

The template is in the template group `Templates/Applications`.

## Link the template to the machines

1. Go to **Data collection > Hosts** and open the host of the machine.
2. In **Templates**, add `intercert client by Zabbix agent`.
3. If the metrics address is not the default, set `{$INTERCERT.METRICS.URL}` on the host.
4. Click **Update**.

The host must have a Zabbix agent interface. Passive and active agents both work.

## Macros

| Macro | Default | Meaning |
|---|---|---|
| `{$INTERCERT.METRICS.URL}` | `http://127.0.0.1:6302/metrics` | The URL of the metrics. It must agree with `client.metrics-addr`. |
| `{$INTERCERT.EXPIRY.WARN}` | `14d` | A certificate with less time left gives a warning. |
| `{$INTERCERT.EXPIRY.HIGH}` | `7d` | A certificate with less time left gives a high problem. |
| `{$INTERCERT.DELIVERY.MAX}` | `24h` | The longest time without a successful delivery. |

The client renews a certificate with a third of its lifetime left. For a certificate of 90 days,
this is 30 days. Keep `{$INTERCERT.EXPIRY.WARN}` less than this, or the warning comes before a
normal renewal. For certificates with a short lifetime, set lower values on the host.

## Items

| Item | Source |
|---|---|
| Get metrics | `web.page.get`. The text of `/metrics`, kept for 1 hour. |
| Last successful delivery | `intercert_client_last_success_timestamp_seconds` |
| Renewal stream connected | `intercert_client_renewal_stream_connected` |

The discovery rule finds each DNS name in
`intercert_client_certificate_expiry_timestamp_seconds` and sets `{#DNS_NAME}` from the label
`name`. For each name it makes these items:

| Item prototype | Source |
|---|---|
| Expiry | `intercert_client_certificate_expiry_timestamp_seconds{name="{#DNS_NAME}"}` |
| Time left | The expiry minus the current time, in seconds. |
| Hook errors | The increase of `intercert_client_hook_runs_total{name="{#DNS_NAME}",result="error"}`. |

A name gets its items after the first delivery of its certificate.

## Triggers

| Trigger | Severity | Meaning and action |
|---|---|---|
| Metrics are not available | Average | The agent got no metrics for 10 minutes. Make sure that the client runs and that `client.metrics-addr` agrees with the macro. |
| Expires in less than `{$INTERCERT.EXPIRY.WARN}` | Warning | The renewal is late. Look at the log of the client and at the Insights page of the server. |
| Expires in less than `{$INTERCERT.EXPIRY.HIGH}` | High | The renewal failed. Act now. The warning trigger depends on this trigger, so only one shows. |
| No successful delivery for `{$INTERCERT.DELIVERY.MAX}` | Average | The client delivers each certificate at each reconcile. Look at the log of the client, the outputs and the hooks. |
| A hook failed in the last hour | Warning | The client wrote the certificate, but a hook failed. The web server can still use the old certificate. |
| No renewal stream for 30 minutes | Warning | The client still gets renewals at each reconcile, but later. Look at the network path to the server. |

The delivery and the stream triggers do not fire before the first delivery. A machine that waits
for approval has no delivery and no stream. The server shows these machines.

## Windows

- Use Zabbix agent 2 as a Windows service. Zabbix agent 1 also works.
- The agent must run on the same machine as the client, because the address is a loopback address.
- The client runs as a Windows service. Read [windows.md](windows.md). Set
  `client.metrics-addr` in its configuration file and restart the service.
- Windows Firewall does not block a connection to `127.0.0.1`. You do not need a rule.
- To make sure that the metrics are available, run this command in PowerShell:

  ```powershell
  (Invoke-WebRequest -UseBasicParsing http://127.0.0.1:6302/metrics).Content
  ```

## Limits

- The template does not monitor the identity certificate of the machine. Before approval, its
  metrics have the value NaN, and a Zabbix item cannot keep NaN. The server shows machines with an
  old identity.
- The template does not use `intercert_client_requests_total`. Use the log of the client for a
  failed request.

`pkg/client/zabbix_test.go` makes sure that each metric name and label in the template exists in
the client.
