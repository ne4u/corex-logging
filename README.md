# coreX Logging Pipeline

OpenSearch + OpenSearch Dashboards + OpenSearch MCP server for request + WAF + MCP Gateway logs, using Docker Compose.

This is a standalone project that runs alongside the [coreX Platform](https://github.com/ne4u/corex-plat) stack. It provides the OpenSearch storage, Dashboards UI, and an OpenSearch MCP server (tool interface for querying logs) for Angie request logs, WAF (policy-agent) events, and MCP Gateway events.

> **Note:** The [Vector](https://vector.dev) log collector that ships logs from Angie, the policy-agent and the MCP Gateway into OpenSearch is part of the coreX Platform. This repo no longer runs a Vector service — it only provides OpenSearch, OpenSearch Dashboards, and the OpenSearch MCP server. Its configuration is generated from the sinks on the platform's Log Pipeline page.

## Architecture

```
corex-plat stack                             corex-logging stack
┌──────────┐   ┌─────────┐                ┌────────────┐
│ Angie    │   │ Vector  │ ─────────────> │ OpenSearch │
│ (corex)  │   │ (corex) │                │ corex-log-*│
└──────────┘   └─────────┘                ├────────────┤
┌──────────┐      │                       │ waf-logs-* │
│ policy-  │ ─────┘                       ├────────────┤
│ agent    │                              │ mcp-       │
└──────────┘                              │ events-*   │
┌──────────┐   ┌─────────┐                │            │
│ MCP      │   │ Vector  │ ─────────────> │            │
│ Gateway  │   │ (corex) │                └────────────┤
└──────────┘   └─────────┘                  │
                                          ┌────────────┐
                                          │ Dashboards │
                                          │ :5601      │
                                          └────────────┘
                                          ┌────────────┐
┌──────────┐                              │ OpenSearch │
│ MCP      │  <──── corex-net ──────────> │ MCP Server │
│ clients  │                              │ :9900      │
└──────────┘                              └────────────┘
```

| Log type | Source | OpenSearch Index |
|----------|--------|------------------|
| Request logs | Angie `corex_json` access log, and `corex_tcp` for TCP listeners (syslog) | `corex-log-YYYY.MM.DD` |
| WAF events | policy-agent event log, `/app/data/policy-agent.log` | `waf-logs-YYYY.MM.DD` |
| MCP Gateway events | MCP Gateway event log, `/app/data/mcp/events.ndjson` | `mcp-events-YYYY.MM.DD` |

These are the default index names of the platform's `elasticsearch` sink. If a sink overrides them (`index`, `index_corex`, `index_waf`, `index_mcp`), the names must still match the index templates in `scripts/index-templates/`.

Vector (in the coreX Platform) collects the logs, decodes JA4 TLS fingerprints, request fingerprints (`req_fp`) and unique request IDs into sub-fields, and ships them to separate indices in this stack.

## Prerequisites

1. **coreX Platform stack running** via `docker compose up -d` in the `corex-plat/` directory (this includes the Vector log collector)
2. **Docker Compose** (v2+)

## Setup

### 1. Configure environment

```bash
cd corex-logging
cp .env.example .env
# Edit .env — set OPENSEARCH_ADMIN_PASSWORD
#   Must be 16+ chars with uppercase, lowercase, digit, and special char.
#   Avoid '#' in the password (Docker Compose .env parsing may truncate at '#').
```

By default, OpenSearch data is stored in a Docker named volume (`opensearch-data`). To use a host directory instead (e.g. NFS/network storage), uncomment and set `OPENSEARCH_DATA_DIR` in `.env`:

```env
OPENSEARCH_DATA_DIR=/mnt/nsf-volume/opensearch
```

The directory must exist and be writable by the OpenSearch container (UID 1000). Create it before starting the stack:

```bash
mkdir -p /mnt/nsf-volume/opensearch
chown 1000:1000 /mnt/nsf-volume/opensearch
```

The `opensearch-mcp` service joins the external `corex-net` network so the coreX Platform and other MCP clients can reach it. If your coreX Platform deployment uses a non-default Docker Compose project name, update `COREX_NETWORK_NAME` in `.env` to match the external network name:

```env
COREX_NETWORK_NAME=haproxy_manager_corex-net
```

You can verify the network name with:
```bash
docker network ls | grep corex-net
```

### 2. Start the logging stack

```bash
docker compose up -d
```

This starts three services:
- **opensearch** — single-node OpenSearch with security plugin (demo certs), port 9200
- **opensearch-dashboards** — OpenSearch Dashboards UI, port 5601
- **opensearch-mcp** — OpenSearch MCP server (streamable HTTP transport), port 9900; joins both `logging-net` (to reach OpenSearch) and `corex-net` (so the coreX Platform / MCP clients can reach it)

Wait for OpenSearch to become healthy:
```bash
docker compose logs -f opensearch
# Wait for "Active license is now ..." / cluster health yellow/green
```

### 3. Create index templates, Dashboards patterns, and dashboards

```bash
OPENSEARCH_ADMIN_PASSWORD=YourPassword ./scripts/setup-opensearch.sh
```

This creates:
- OpenSearch index templates for `corex-log-*`, `waf-logs-*`, and `mcp-events-*` with explicit field mappings (JA4 sub-fields, req_fp sub-fields, IP types, MCP Gateway audit fields, etc.)
- Dashboards index patterns so the Discover UI can browse all indices
- Saved searches: "4xx/5xx Errors", "Slow Requests (>1s)", "WAF Blocked Requests", "Security Rule Hits", "Request Correlation (Requests + WAF)", "MCP Gateway Errors", "MCP Gateway Denied", "MCP Gateway DLP/Guardrail Hits", "MCP Gateway Slow Requests (>1s)"
- Dashboards: "CoreX Request Overview" (9 panels), "CoreX WAF Overview" (11 panels), and "MCP Gateway Overview" (9 panels). See [Dashboards](#dashboards).

The script can be re-run at any time. Objects it created before are updated in place, which also overwrites changes made to them in the UI; save your own versions under another title. In your own saved searches on `corex-log-*`, it only replaces columns that have [old field names](#request-log-fields), such as `client`, and resets a sort order by one of them.

### 4. Verify data in OpenSearch

Once Vector (in the coreX Platform) is configured to ship logs to this OpenSearch instance:

```bash
# Check request log count
curl -sku admin:$OPENSEARCH_ADMIN_PASSWORD https://localhost:9200/corex-log-*/_count

# Check a sample document — verify JA4 and req_fp sub-fields are decoded
curl -sku admin:$OPENSEARCH_ADMIN_PASSWORD https://localhost:9200/corex-log-*/_search?size=1 | python3 -m json.tool

# Check WAF log count (generate WAF traffic first by triggering a WAF rule)
curl -sku admin:$OPENSEARCH_ADMIN_PASSWORD https://localhost:9200/waf-logs-*/_count

# Check MCP Gateway log count
curl -sku admin:$OPENSEARCH_ADMIN_PASSWORD https://localhost:9200/mcp-events-*/_count
```

### 5. Open OpenSearch Dashboards

Navigate to `http://localhost:5601` and log in with `admin` / your `OPENSEARCH_ADMIN_PASSWORD`.

Go to **Discover** and select the `corex-log-*`, `waf-logs-*`, or `mcp-events-*` index pattern to browse logs. The decoded JA4 sub-fields (`ja4_proto`, `ja4_version`, `ja4_sni`, etc.) and req_fp sub-fields (`req_fp_method`, `req_fp_path_depth`, `req_fp_hdr_count`, etc.) are available as searchable columns in the request index. MCP Gateway audit fields (`method`, `tool`, `action`, `status`, `latency_ms`, etc.) are available in the MCP Gateway index.

## Dashboards

| Dashboard | Panels |
|-----------|--------|
| CoreX Request Overview | Request summary, requests over time by outcome, response time (median, p95, p99), status codes, top hosts, top countries, top client IPs, top ASN organizations, top request paths |
| CoreX WAF Overview | WAF summary compared with the previous period, blocked vs. detected over time, attack categories, top rules, top paths, top source IPs, severity, events by protection (WAF rules, rate limits, bans, ...), top hosts, top countries, attacks by weekday and hour |
| MCP Gateway Overview | MCP summary, requests over time by outcome, latency (median, p95, p99), top tools, top servers, top identities, methods, decisions, slowest tools |

Click a row of a list to filter the dashboard by it. Drag across a chart over time to zoom in. All panels follow the time range, the search bar and the filters.

The request dashboard and the "4xx/5xx Errors" search leave out TCP sessions, which are in `corex-log-*` too. To see those, search for `session_time: *`.

The WAF dashboard counts like **Metrics → WAF** in the coreX Platform:

- It counts requests, not events: a request that matched three rules counts once, but appears under each of the three rules.
- A request is *blocked* if a WAF rule, rate limit, ban or other protection stopped it, and *detected* if a rule matched but the request was let through.
- The CRS rules that only add up scores (949xxx, 959xxx, 980xxx) are left out of rules and categories. So are agent governance and business logic events, which have the modules `governance` and `logic`.
- OpenSearch estimates the number of different requests, IPs and so on. Large numbers can be off by a fraction of a percent, and the lower rows of a top 10 by a little more if there are many different values.

Countries, cities and ASN organizations come from the `country`, `country_name`, `city`, `asn` and `asn_org` fields, which the coreX Platform adds to the logs. Their panels stay empty until it does, see [Country, city and ASN](#country-city-and-asn).

The panels are [Vega](https://vega.github.io/vega/) visualizations, defined in `scripts/dashboard_panels.py`. Edit that file and re-run `scripts/setup-dashboards.py` to change them.

## Upgrading

1. Pull the new images and restart: `docker compose pull --ignore-buildable && docker compose up -d --build`. OpenSearch cannot be downgraded on the same data, so take a snapshot or a copy of the data directory first.
2. Re-run `./scripts/setup-opensearch.sh` to install the current index templates and update the dashboards.

An index template only applies to indices created after it. Existing indices keep their old mapping, so panels that use new fields show an error, no data or `0` until the next daily index is created (midnight UTC). After that, those panels leave out the days before the upgrade. The logs of those days are still there; to see them in all panels, [rebuild their indices](#rebuild-indices-with-an-old-mapping).

When coming from the earlier, HAProxy-based coreX Manager:

- Existing indices are kept, but their documents have the old field names (`client`, `path`, `be_response_time`, ...), so the new dashboards show them only in part. See [Request log fields](#request-log-fields) for the new names.
- `setup-opensearch.sh` moves the columns of your own saved searches on `corex-log-*` to the new field names, and removes columns that are no longer logged. Logs from before the upgrade have no values in the new columns. It does not change what a search looks for, but lists the searches that look for old fields. Check those yourself, as values can differ too: `total_time > 1000` is now `request_time > 1`.
- MCP Gateway events moved from `mcp-gateway-logs-*` to `mcp-events-*`. The old indices, their template and their index pattern are left alone. Delete the `mcp-gateway-logs-*` index pattern in Dashboards once its indices are gone, or Dashboards reports "No matching indices found".

### Rebuild indices with an old mapping

After step 2, list the indices that still have an old mapping. This changes nothing:

```bash
OPENSEARCH_ADMIN_PASSWORD=YourPassword ./scripts/rebuild-indices.py
```

Then pass the names of those to rebuild:

```bash
OPENSEARCH_ADMIN_PASSWORD=YourPassword ./scripts/rebuild-indices.py corex-log-2026.12.26 waf-logs-2026.12.26
```

The script copies each index, checks that the copy is complete, deletes the index, creates it again from the current template and copies the logs back. It needs free disk space for a second copy of the largest index. If it is interrupted, run it again with the same names. While an index is being rebuilt, the dashboards show its day only in part.

The index of today (UTC) can be rebuilt while logs come in, but a log that arrives in the instant the index is replaced is lost. Rebuild it after midnight UTC to rule that out.

This does not add fields that the logs never had: logs from before the [lookup of country and ASN](#country-city-and-asn) stay without them, and indices of the HAProxy-based coreX Manager keep their old field names.

## Request Log Fields

One document per request from Angie's `corex_json` log format. Angie writes an empty string when a field has no value, so a query for "has a value" has to leave those out: `waf_action: * and not waf_action: ""`. Numbers and IP addresses that are empty or malformed are not indexed, but the document is.

| Field | Description | Replaces (HAProxy) |
|-------|-------------|--------------------|
| `client_ip`, `client_port` | Client address | `client` |
| `country`, `country_name`, `city` | Where the client IP is: ISO country code (`US`), and the English names of the country (`United States`) and city. See [Country, city and ASN](#country-city-and-asn) | `country`, `city` |
| `asn`, `asn_org` | Whose network the client IP is in: AS number (`AS7922`) and organization (`Comcast Cable Communications, LLC`). See [Country, city and ASN](#country-city-and-asn) | same |
| `listener` | Listener name | `frontend` |
| `host`, `method`, `status`, `referer`, `user_agent` | Request and response basics | same |
| `uri` | Request URI with its query string. `uri.keyword` is the exact value, `uri.path` the path without the query string | `path`, `query` |
| `bytes` | Response body size in bytes | `bytes_out` |
| `request_time` | Total time in **seconds** (float) | `total_time` (ms) |
| `upstream`, `upstream_status`, `upstream_time` | Backend server, its status, and its time in **seconds**. A retried request lists every attempt (`502, 200`); its `upstream_time` is then shown but not indexed as a number | `backend`, `server`, `be_response_time` (ms) |
| `status_source` | Where the status came from, e.g. `edge` when the policy-agent answered | same |
| `tls_version`, `tls_cipher`, `sni` | TLS connection | new |
| `ja4`, `ja4l`, `ja4h`, `ja4t`, `h2fp`, `h3fp` | Client fingerprints, as far as they are enabled in the platform | `ja4` |
| `waf_action`, `waf_anomaly_score`, `waf_rule_id`, `waf_rules` | WAF result: action, score, first rule, and all rules (comma-separated) | `waf_status`, `waf_rules_hit`, `waf_rule_ids` |
| `risk_score`, `risk_rules_hit`, `risk_rules_hit_count`, `risk_hit_density` | Risk scoring. `risk_hit_density` is now a number (percent) | same |
| `bot_verified`, `bot_slug`, `bot_method`, `bot_key_id` | Verified bots (`bot_verified` is `1` or `0`) | new |
| `cxid`, `beacon_trusted`, `csp_report`, `asset_beacon` | Page Protect | new |
| `principal_*`, `gov_decision`, `gov_scope`, `gov_approval_id` | Agent governance, when it is enabled | new |
| `request_id`, `unique_id` | Angie's request ID, and the ID shared with the WAF events | `unique_id` |

TCP listeners log one document per session with `client_ip`, `country`, `country_name`, `city`, `asn`, `asn_org`, `listener_addr`, `listener_port`, `upstream`, `status`, `bytes_in`, `bytes_out` and `session_time` (seconds).

The platform no longer logs `xff`, `asn_network`, `action`, `sec_rule`, `rl_name` and `termination`. Matches of security rules and rate limits are now WAF events, see below.

### Country, city and ASN

The coreX Platform's Vector looks up `client_ip` in the MaxMind databases and adds `country`, `country_name`, `city`, `asn` and `asn_org` to request logs, TCP sessions and WAF events. This needs:

- a coreX Platform version that adds these fields,
- the GeoLite2 City and ASN databases, which the coreX Platform downloads once a MaxMind license key is set there. With only the Country database, `city` is missing. Without the ASN database, `asn` and `asn_org` are.
- an **Apply** in the coreX Platform after the first download, and after an upgrade to a version that adds more fields.

The fields are missing for addresses that the database does not know, such as private ones, and for logs written before the lookup was active. MCP Gateway events have no client IP, so they have none of these fields either.

## WAF Event Fields

The policy-agent writes one event per decision, not only for the WAF. These are in `waf-logs-*`:

| Field | Description | Example |
|-------|-------------|---------|
| `module` | What decided: `waf`, `rules`, `ratelimit`, `bans`, `policy`, `armor`, `req_fp`, `logic`, `leak_watch`, `governance` | `waf` |
| `action` | `pass`, `deny`, `redirect` or `challenge` | `deny` |
| `status` | HTTP status of a denial, otherwise `0` | `403` |
| `rule_id`, `severity`, `msg` | The rule that decided | `942100`, `CRITICAL` |
| `client_ip`, `host`, `uri`, `ja4`, `ja4h`, `unique_id` | The request | |
| `country`, `country_name`, `city` | Where the client IP is, see [Country, city and ASN](#country-city-and-asn) | `US`, `United States`, `Minneapolis` |
| `asn`, `asn_org` | Whose network the client IP is in | `AS7922`, `Comcast Cable Communications, LLC` |
| `detail.*` | Details of the module. For the WAF, `detail.rules.rule_id`, `.severity` and `.msg` list every rule that matched. To search for values of the same rule, use `detail.rules: { rule_id: "942100" and severity: "CRITICAL" }` | |
| `logic_*`, `reason`, `identity`, `issuer`, `claim`, `source`, `object`, `repeats` | Business logic events | |
| `agent.*` | Governance events: `identity_id`, `identity_name`, `team_id`, `decision`, `scope`, `approval_id`, `budget`, `chain`, `trace_id`, ... `mcp-events-*` has the same object, so HTTP and MCP events of an agent can be joined on `agent.trace_id` | |

## Decoded Fields

The fields below are decoded by Vector (in the coreX Platform) before logs are shipped to OpenSearch. They are documented here so you know what's available to query and visualize in Dashboards.

### JA4 (TLS fingerprint)

The `ja4` field is fully decoded into human-readable sub-fields:

| Field | Description | Example |
|-------|-------------|---------|
| `ja4_proto` | Raw protocol code | `t` |
| `ja4_protocol` | Decoded protocol name | `TLS` |
| `ja4_version` | Raw version code | `13` |
| `ja4_tls_version` | Decoded TLS version | `TLSv1.3` |
| `ja4_sni` | Raw SNI code | `d` |
| `ja4_sni_present` | Decoded SNI status | `domain` |
| `ja4_cipher_count` | Number of cipher suites (integer) | `15` |
| `ja4_ext_count` | Number of extensions (integer) | `16` |
| `ja4_alpn` | Raw ALPN code | `h2` |
| `ja4_alpn_decoded` | Decoded ALPN | `h2` or `none` |
| `ja4_cipher_hash` | Truncated SHA-256 of cipher list | `8daaf6152771` |
| `ja4_ext_hash` | Truncated SHA-256 of extensions+sigalgs | `b186095e22b6` |
| `ja4_a` | Full JA4_a prefix (10 chars) | `t13d1516h2` |
| `ja4_b` | Cipher hash | `8daaf6152771` |
| `ja4_c` | Extension hash | `b186095e22b6` |

Protocol decode map: `t`→TLS, `d`→DTLS, `q`→QUIC

Version decode map: `13`→TLSv1.3, `12`→TLSv1.2, `11`→TLSv1.1, `10`→TLSv1.0, `s3`→SSLv3, `s2`→SSLv2, `d1`→DTLSv1.0, `d2`→DTLSv1.2, `d3`→DTLSv1.3

SNI decode map: `d`→domain (SNI present), `i`→ip (no SNI)

### req_fp (HTTP request fingerprint)

The `req_fp` field (15 underscore-separated fields, all from the request) is decoded into human-readable sub-fields. The base62-encoded path (field 1) is kept as a raw keyword for fingerprint matching — the `uri` field already has the human-readable request path. All other encoded field codes are mapped to human-readable values.

| Field | Description | Example |
|-------|-------------|---------|
| `req_fp_path_b62` | Raw base62-encoded path (for fingerprint matching) | `1fT` |
| `req_fp_method_raw` | Raw 2-char method code | `ge` |
| `req_fp_method` | Decoded HTTP method | `GET` |
| `req_fp_http_ver_raw` | Raw version code | `11` |
| `req_fp_http_ver` | Decoded HTTP version | `HTTP/1.1` |
| `req_fp_path_depth` | Path depth (count of `/`) | `3` |
| `req_fp_param_keys` | First chars of parameter names | `ns` |
| `req_fp_param_types_raw` | Raw parameter type codes | `is` |
| `req_fp_param_lens` | Parameter value lengths (dash-separated) | `5-10` |
| `req_fp_ctype` | Raw Content-Type subtype (4 chars) | `json` |
| `req_fp_hdr_count` | Header count (integer) | `12` |
| `req_fp_hdr_list` | Sorted header name initials | `acch` |
| `req_fp_accept_lang` | Raw Accept-Language (4 chars) | `enus` |
| `req_fp_auth_type_raw` | Raw auth type code | `b` |
| `req_fp_auth_type` | Decoded auth type | `basic` |
| `req_fp_cookie_raw` | Raw cookie code | `c` |
| `req_fp_cookie` | Decoded cookie status | `present` |
| `req_fp_cookie_fields` | Cookie field name initials | `stu` |
| `req_fp_referer_raw` | Raw referer code | `s` |
| `req_fp_referer` | Decoded referer status | `same-origin` |

The response status and size are not part of the fingerprint; use `status` and `bytes`. Older 17-field fingerprints are still decoded, without their last two fields.

Method decode map: `ge`→GET, `po`→POST, `pu`→PUT, `de`→DELETE, `pa`→PATCH, `he`→HEAD, `op`→OPTIONS, `co`→CONNECT, `tr`→TRACE

HTTP version decode map: `09`→HTTP/0.9, `10`→HTTP/1.0, `11`→HTTP/1.1, `20`→HTTP/2.0, `30`→HTTP/3.0

Auth type decode map: `n`→none, `b`→basic, `t`→bearer, `d`→digest, `o`→other

Cookie decode map: `c`→present, `n`→absent

Referer decode map: `n`→none, `s`→same-origin, `x`→cross-origin

Param type decode map (raw field, not auto-decoded): `i`→int, `f`→float, `s`→string, `c`→char, `b`→bool, `t`→time, `d`→date, `z`→datetime+tz, `e`→empty, `o`→object, `l`→list

### unique_id (request identifier)

The `unique_id` field is a hex-encoded composite identifier that the policy-agent creates, in the format of HAProxy's `%ID`. It's used as the OpenSearch document `_id` for deduplication, and also decoded into structured sub-fields.

Format: `{client_ip}:{client_port}_{timestamp}_{counter}:{pid}` (3 underscore-separated parts, all hex)

Example: `4A07F20E:8C04_6A9889FC_14FD:0012`

| Field | Description | Example |
|-------|-------------|---------|
| `unique_id` | Raw unique ID | `4A07F20E:8C04_6A9889FC_14FD:0012` |
| `unique_id_client_ip` | Client IP decoded from hex | `74.7.242.14` |
| `unique_id_client_port` | Client port decoded from hex | `35844` |
| `unique_id_timestamp` | Unix timestamp (epoch seconds) decoded from hex | `1788420092` |
| `unique_id_timestamp_iso` | ISO 8601 timestamp (UTC) | `2026-08-31T12:41:32Z` |
| `unique_id_request_counter` | Request counter decoded from hex | `5373` |
| `unique_id_pid` | Process ID decoded from hex | `18` |

If `unique_id` is missing, a UUID v4 is generated for the document `_id` and the decoded sub-fields are not set.

### MCP Gateway audit fields

The MCP Gateway emits one JSON audit event per request, with fields for the calling identity, target server, MCP method, and authorization/guardrail outcomes. These fields are available in the `mcp-events-*` index:

| Field | Description | Example |
|-------|-------------|---------|
| `@timestamp` | Event timestamp (ISO 8601 with nanosecond precision) | `2026-09-13T02:41:26.006727176+00:00` |
| `request_id` | Unique request identifier (16-char hex) | `e76c9edc36774adf` |
| `session_id` | MCP session identifier | `R3AvIq9SXgR4hE2h7-1vZJ2Df7GQxDrpo-BhqhjLJMM` |
| `identity_id` | Calling identity ID (integer) | `2` |
| `identity_name` | Calling identity name | `grok-agent` |
| `team_id` | Calling team ID (integer) | `2` |
| `team_name` | Calling team name | `platform` |
| `server_id` | Target MCP server ID (integer) | `3` |
| `server_name` | Target MCP server name | `corex-manager` |
| `method` | MCP method | `tools/call` |
| `tool` | Tool name (for `tools/call`), format `server__tool` | `corex-manager__list_users` |
| `resource_uri` | Resource URI (for `resources/read`), null otherwise | `null` |
| `prompt` | Prompt name (for `prompts/get`), null otherwise | `null` |
| `action` | Decision: `allow`, `deny`, `dlp_blocked`, `guardrail_blocked`, `blocked`, `auth_failed`, `rate_limited`, `ip_rate_limited`, `approval_pending`, ... | `allow` |
| `status` | Request outcome: `ok`, `upstream_error`, `policy_denied`, `auth_failed`, `rate_limited`, ... | `ok` |
| `latency_ms` | Request latency in milliseconds (integer) | `395` |
| `error` | Error message (null when status is `ok`) | `null` |
| `bytes_in` | Request payload size in bytes (long) | `51` |
| `bytes_out` | Response payload size in bytes (long) | `1096` |
| `dlp_hits` | DLP (Data Loss Prevention) rule hits: `rule`, `detector`, `action`, `count` | `null` |
| `guardrail_hits` | Guardrail rule hits: `rule`, `pack`, `action`, `count` | `null` |
| `params`, `result` | Request and response payload, only with `MCP_LOG_PAYLOADS=true` in the gateway | |
| `agent.*` | Governance decision, the same object as in [WAF events](#waf-event-fields) | |

Query the hits by their sub-fields, for example `dlp_hits.rule: "ssn"`.

## Services

| Service | Port | Description |
|---------|------|-------------|
| OpenSearch | 9200 | Search engine API (HTTPS) |
| OpenSearch Dashboards | 5601 | Web UI for querying and visualizing logs |
| OpenSearch MCP Server | 9900 | MCP server exposing OpenSearch as a tool (streamable HTTP, read-only) |

## OpenSearch MCP Server

The `opensearch-mcp` service exposes OpenSearch as an [MCP](https://modelcontextprotocol.io/) tool server using the [opensearch-mcp-server-py](https://pypi.org/project/opensearch-mcp-server-py/) package. It runs on port 9900 with the streamable HTTP transport and is configured read-only (`OPENSEARCH_SETTINGS_ALLOW_WRITE=false`) so MCP clients can search and inspect logs but cannot modify indices or settings.

The service joins two Docker networks:
- **`logging-net`** — to reach the `opensearch` service (`OPENSEARCH_URL=https://opensearch:9200`)
- **`corex-net`** (external, `haproxy_manager_corex-net`) — so the coreX Platform and other MCP clients on the coreX network can reach it at `opensearch-mcp:9900`

To register the OpenSearch MCP server as a tool in the coreX Platform, point the MCP client at:
```
http://opensearch-mcp:9900
```

Authentication uses the same `OPENSEARCH_ADMIN_PASSWORD` as the rest of the stack (mapped to `OPENSEARCH_PASSWORD` for the MCP server) with username `admin`. TLS verification is disabled (`OPENSEARCH_SSL_VERIFY=false`) because OpenSearch uses bundled demo certificates.

## Log Correlation

Request logs and WAF events share the same `unique_id` field: the policy-agent creates it, writes it to its own events and hands it to Angie for the request log. This allows correlating a request's log entry with all WAF events for that request.

### Combined Saved Search (auto-created)

The setup script creates a combined index pattern `corex-log-*,waf-logs-*` with `@timestamp` as the common time field, plus a saved search "Request Correlation (Requests + WAF)". To use it:

1. Open Dashboards → Discover
2. Open the saved search "Request Correlation (Requests + WAF)"
3. Add a filter: `unique_id` = the request ID you want to investigate (e.g. `4A07F20E:8C04_6A9889FC_14FD:0012`)
4. You'll see the request log entry and all WAF events for that request, sorted by `@timestamp`

The `@timestamp` field is added by Vector to both log types (parsed from `ts` for request logs and from the WAF log's `time` or `timestamp` field for WAF logs; the redundant source time fields are dropped) so the combined index pattern has a working time picker.

The saved search defaults to these columns after the time: `unique_id`, `client_ip`, `asn_org`, `country_name`, `city`, `host`, `uri`, `status`, `module`, `action`, `rule_id`, `msg`. Columns only contain values for the row's source index (e.g. `msg` is only set on `waf-logs-*` rows).

### OpenSearch Transform (optional, for advanced analysis)

For a more structured correlation, you can use OpenSearch's [Transform](https://docs.opensearch.org/latest/data-prepper/transform/) feature to continuously join WAF events with request logs on `unique_id` into a new `corex-corlated-*` index. Each document in the correlated index would contain the full request context (method, URI, status, JA4) plus an array of WAF rule hits.

To set this up manually:

1. Create a transform that pivots WAF events by `unique_id` and joins with `corex-log-*`:

```bash
curl -ku admin:$OPENSEARCH_ADMIN_PASSWORD -X PUT \
  "https://localhost:9200/_plugins/_transform/corex-correlated" \
  -H 'Content-Type: application/json' \
  -d '{
    "transform": {
      "enabled": true,
      "continuous": true,
      "source_index": ["waf-logs-*"],
      "pivot": {
        "group_by": {
          "unique_id": { "terms": { "field": "unique_id" } }
        },
        "aggregations": {
          "waf_rule_ids": { "terms": { "field": "rule_id" } },
          "waf_actions": { "terms": { "field": "action" } },
          "waf_event_count": { "value_count": { "field": "rule_id" } },
          "waf_messages": { "top_hits": { "size": 10, "sort": [{ "@timestamp": "asc" }], "_source": ["msg", "severity", "uri", "client_ip"] } }
        }
      },
      "target_index": "corex-correlated",
      "schedule": { "interval": { "period": 1, "unit": "minutes" } }
    }
  }'
```

2. Create an index template for the correlated index with the request fields you want to join:

```bash
curl -ku admin:$OPENSEARCH_ADMIN_PASSWORD -X PUT \
  "https://localhost:9200/_index_template/corex-correlated" \
  -H 'Content-Type: application/json' \
  -d @scripts/index-templates/corex-log.json
```

3. Use an [enrichment pipeline](https://docs.opensearch.org/latest/data-prepper/transform/) to enrich the correlated documents with request fields (method, URI, status, JA4) by looking up `unique_id` in `corex-log-*`.

4. Create a Dashboards index pattern for `corex-correlated` to visualize WAF rule hits with full request context.

## Troubleshooting

### No logs appearing in OpenSearch

Vector (in the coreX Platform) ships logs into this OpenSearch instance. If no documents are appearing:

1. Verify this stack is up and OpenSearch is healthy: `docker compose ps` and `docker compose logs opensearch`
2. Verify Vector in the coreX Platform is configured to ship to this OpenSearch (`opensearch:9200` on the shared network, with the correct admin password)
3. Check the Vector logs of the coreX Platform for sink/transport errors

### OpenSearch health check fails

1. Check OpenSearch logs: `docker compose logs opensearch`
2. Ensure `OPENSEARCH_ADMIN_PASSWORD` is at least 16 characters
3. Ensure Docker has at least 4GB of memory allocated (OpenSearch + Dashboards)

### Demo certificates warning

This setup uses OpenSearch's bundled demo certificates (`esnode.pem`, `root-ca.pem`). These are for development/internal use only. For production, replace with custom TLS certificates by mounting your certs and updating `opensearch/opensearch.yml`.

## Files

```
corex-logging/
├── docker-compose.yml          # OpenSearch + Dashboards + OpenSearch MCP server
├── .env.example                # Config template (passwords, network/volume names)
├── README.md                   # This file
├── opensearch-dashboards/
│   └── opensearch_dashboards.yml # Dashboards config (connects to OpenSearch)
└── scripts/
    ├── setup-opensearch.sh     # Create index templates + Dashboards patterns + dashboards
    ├── setup-dashboards.py     # Create saved searches, visualizations, and dashboards
    ├── dashboard_panels.py     # Vega specs of the dashboard panels
    ├── rebuild-indices.py      # Rebuild indices that still have an old field mapping
    ├── delete-dashboards-objects.py # Remove saved objects created by setup-dashboards.py
    └── index-templates/
        ├── corex-log.json      # OpenSearch index template for request logs
        ├── waf-logs.json       # OpenSearch index template for WAF logs
        └── mcp-events.json    # OpenSearch index template for MCP Gateway logs
```
