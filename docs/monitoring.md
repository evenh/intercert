# Monitoring and alerts

The server and the client give Prometheus metrics. The rules in
[hack/deploy/prometheus/alerts.yaml](../hack/deploy/prometheus/alerts.yaml) follow the alerts of cert-manager. This page tells what
the metrics mean and how to load the rules.

If you change a rule, run `promtool test rules hack/deploy/prometheus/alerts_test.yaml`. CI runs
the same tests.

## Cardinality

No metric has a serial number, a fingerprint or a machine ID as a label. The labels are a DNS name,
a state or a rate limit, and each one has a fixed set of values. The number of series for each
certificate metric is the number of DNS names that an administrator allowed. The count of the
gRPC metrics is the number of methods times the number of status codes.

## Server metrics

The server serves `/metrics` on its own listener (`--metrics-addr`, default `:6302`). Prometheus
scrapes port 6302. The listener has no authentication. Use a NetworkPolicy or a rule of the
service mesh, so that only Prometheus can reach the port. If `--metrics-addr` is empty, the
listener is off. The metrics from the database are the same on all replicas. Use `max()` for them
and not `sum()`. The server reads the database at most each 30 seconds, also if you scrape more
often.

| Metric | Labels | Meaning |
|---|---|---|
| `intercert_certificate_expiry_timestamp_seconds` | `name` | End of validity of the certificate of each allowed DNS name. |
| `intercert_certificate_start_timestamp_seconds` | `name` | Start of validity of the certificate of each allowed DNS name. The alerts use it to find the part of the lifetime that is left. |
| `intercert_certificate_renewal_timestamp_seconds` | `name` | The time when CertMagic starts to renew: one third of the lifetime before the end. The CA can ask for an earlier renewal with ARI. |
| `intercert_certificates` | `state` | Allowed DNS names by the state of the certificate: `valid`, `expired` or `missing`. |
| `intercert_machine_certificates` | `state` | Certificates on machines: `current`, `delivered`, `outdated`, `check_failed` or `unknown`. |
| `intercert_machines` | `state` | Machines by state. |
| `intercert_machines_online` | | Machines that the server saw in the last minute. |
| `intercert_policy_names` | `state` | DNS names that wait for or have a decision of an administrator. |
| `intercert_server_certificate_expiry_timestamp_seconds` | | End of validity of the server certificate from `server.tls-cert-file`. Only with a certificate file. |
| `intercert_acme_limit_used_ratio` | `limit` | The estimate of the use of a rate limit of the CA: `new_orders`, `certificates_per_domain`, `duplicate_certificates` or `failed_validations`. 1 means that the limit is full. |
| `intercert_acme_paused_names` | | DNS names that wait after a failed order. |
| `intercert_acme_pause_until_timestamp_seconds` | `name` | End of the wait of each name. |
| `intercert_pending_revocations` | | Replaced certificates that the CA did not revoke yet, after a revoke as compromised. |
| `intercert_acme_events_total` | `event` | CertMagic events on one replica, for example `cert_obtained` and `cert_failed`. Use `sum()`. |
| `intercert_grpc_requests_total` | `method`, `code` | gRPC calls on one replica. |
| `intercert_grpc_request_duration_seconds` | `method` | Duration of the unary calls. |
| `intercert_renewal_subscribers` | | Open renewal streams on one replica. |
| `intercert_server_notifications_total` | `result` | Messages to the Slack webhook on one replica: `sent`, `failed` or `dropped`. Use `sum()`. It exists only if `server.slack-webhook-url-file` is set. |

The server also gives the metrics of the Go runtime and of the process.

## Slack

If IT operations reads Slack and not Prometheus, the server can post to a Slack incoming webhook
when an administrator must act. Put the webhook URL in a file and set
`server.slack-webhook-url-file`. If `server.oidc.public-url` is set, each message has a link to
the page of the web UI.

| Event | Message | Limit |
|---|---|---|
| An ACME order failed and the name waits | The name, the error, the end of the wait and the number of failures. | One message for each name in 24 hours. |
| A machine enrolled and waits for approval | The hostname, the first 12 characters of the machine ID and the name of the enrollment key. | One message for each machine in 24 hours. |
| A certificate has less than 20% of its lifetime left | The name and the end of validity. The renewal starts at 33%, so the server did not renew the certificate. | One message for each name in 24 hours. |

The expiry limit is the same as the alert `IntercertCertificateExpiresSoon`. The server makes the
expiry check each hour on one replica. The database remembers each message, so many replicas
send each message once. If the webhook is slow or down, the server does not wait. It puts at most
16 messages in a queue, drops the others and logs a warning. The hourly check puts
a message in the queue again for each machine that still waits for approval and for each name that
still waits after a failed order. A message that the webhook refused or that the server dropped is
therefore sent again at the next hourly check. Watch `intercert_server_notifications_total`.
The alert `IntercertNotificationsFailing` fires if messages failed or were dropped.

## Client metrics

The client serves `/metrics` if you set `--metrics-addr`, for example `127.0.0.1:6302`.

| Metric | Labels | Meaning |
|---|---|---|
| `intercert_client_certificate_expiry_timestamp_seconds` | `name` | End of validity of the certificate that the outputs have. |
| `intercert_client_certificate_start_timestamp_seconds` | `name` | Start of validity of the certificate that the outputs have. |
| `intercert_client_identity_expiry_timestamp_seconds` | | End of validity of the identity certificate. |
| `intercert_client_identity_start_timestamp_seconds` | | Start of validity of the identity certificate. |
| `intercert_client_requests_total` | `code` | Certificate requests by gRPC status code. |
| `intercert_client_hook_runs_total` | `name`, `result` | Runs of the hooks. The result is `ok` or `error`. |
| `intercert_client_renewal_stream_connected` | | 1 if the renewal stream is open. |
| `intercert_client_last_success_timestamp_seconds` | | The time of the last certificate that the client got. |

### Zabbix

If the machines have a Zabbix agent and no Prometheus, use the Zabbix 7.0 template in
`hack/zabbix/intercert_client.yaml`. Read [zabbix.md](zabbix.md).

## Alerts

The alerts are in four groups. They have a severity label: `critical`, `warning` or `info`.

| Alert | Fires if | Compare with cert-manager |
|---|---|---|
| `IntercertCertificateExpiresSoon` | A certificate has less than 20% of its lifetime left, for 1 hour. | `CertManagerCertExpirySoon` |
| `IntercertCertificateExpiresVerySoon` | A certificate has less than 8% of its lifetime left. | |
| `IntercertCertificateExpired` | A certificate has expired. | |
| `IntercertRenewalOverdue` | The renewal time is more than 1 day ago. | `CertManagerCertNotReady` |
| `IntercertCertificateMissing` | An allowed name has no certificate for 1 day. | |
| `IntercertOrdersPaused` | A name waits after a failed order for 30 minutes. | |
| `IntercertPendingRevocations` | A replaced certificate is still valid at the CA for 1 hour. | |
| `IntercertHittingRateLimits` | A rate limit of the CA is more than 80% used. | `CertManagerHittingRateLimits` |
| `IntercertACMEOrdersFailing` | More than 3 orders failed in 1 hour. | |
| `IntercertDown` | No scrape target of the server is up. | `CertManagerAbsent` |
| `IntercertServerErrors` | More than 5% of the gRPC calls fail with a server error. | |
| `IntercertMachineCertificateOutdated` | A machine has another certificate than the server, for 6 hours. | |
| `IntercertServerCertificateExpiresSoon` | The server certificate from the file has less than 7 days left, for 1 hour. | |
| `IntercertNotificationsFailing` | The server could not send messages to the Slack webhook in the last hour. | |
| `IntercertDecisionsWaiting` | A machine or a name waits for an administrator for 1 day. | |
| `IntercertClient*` | A client has an old or an expiring certificate, no stream, or a failing hook. | |

The expiry alerts use the part of the lifetime that is left, so they work for each lifetime. For
a certificate of 90 days, 20% is 18 days and 8% is about 7 days. intercert renews with a third of
the lifetime left. The limit of 20% must stay less than this, or the alert fires before a normal
renewal.

### Load the rules

With Prometheus, put the file in `rule_files`. With the Prometheus Operator, put the groups in a
`PrometheusRule`:

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: intercert
spec:
  groups: [] # Copy the groups from alerts.yaml.
```

The job label of `IntercertDown` is `intercert`. Change it to the label of your scrape job.
If you have a failure that the rules do not tell, look at the Insights page. It shows the same
numbers with the last errors.
