#!/usr/bin/env python3
"""
Create saved searches, visualizations, and dashboards in OpenSearch Dashboards.

Run after setup-opensearch.sh has created the index patterns. This script
queries Dashboards for the existing index pattern IDs, then creates:

  Saved Searches:
    - 4xx/5xx Errors
    - Slow Requests (>1s)
    - WAF Blocked Requests
    - Security Rule Hits
    - Request Correlation (Requests + WAF)
    - MCP Gateway Errors
    - MCP Gateway Denied
    - MCP Gateway DLP/Guardrail Hits
    - MCP Gateway Slow Requests (>1s)

  Dashboards, whose panels are Vega visualizations (dashboard_panels.py):
    - CoreX Request Overview (9 panels)
        Request Summary, Requests Over Time, Response Time, Status Codes,
        Top Hosts, Top Countries, Top Client IPs, Top ASN Organizations,
        Top Request Paths
    - CoreX WAF Overview (11 panels)
        WAF Summary, WAF Blocked vs. Detected, WAF Attack Categories,
        Top WAF Rules, Top WAF Paths, Top WAF Source IPs, WAF Severity,
        WAF Events by Protection, Top WAF Hosts, Top WAF Countries,
        When Attacks Happen
    - MCP Gateway Overview (9 panels)
        MCP Summary, MCP Requests Over Time, MCP Latency, Top MCP Tools,
        Top MCP Servers, Top MCP Identities, MCP Methods, MCP Decisions,
        Slowest MCP Tools

Objects that already exist (matched by title) are updated in place, so a
re-run after an upgrade moves them to the current field names. In your own
saved searches on corex-log-*, columns of the earlier, HAProxy-based logs are
replaced by the current ones, and sorting by one of those is reset.

Usage:
  OPENSEARCH_ADMIN_PASSWORD=YourPassword ./scripts/setup-dashboards.py
"""
import base64
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request

import dashboard_panels as panels

DASH_HOST = os.environ.get("DASH_HOST", "http://localhost:5601")
OS_HOST = os.environ.get("OS_HOST", "https://localhost:9200")
OS_USER = os.environ.get("OS_USER", "admin")
OS_PASS = os.environ["OPENSEARCH_ADMIN_PASSWORD"]

TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index-templates")

# Request log fields of the earlier, HAProxy-based logs and what replaces them,
# or comes closest. None means that there is nothing like it in the request log
# anymore. bytes_out is not here because TCP sessions still have it.
OLD_FIELDS = {
    "client": "client_ip", "frontend": "listener", "backend": "upstream", "server": "upstream",
    "path": "uri", "query": "uri", "total_time": "request_time",
    "be_response_time": "upstream_time", "action": "waf_action", "waf_status": "waf_action",
    "waf_rules_hit": "waf_rules", "waf_rule_ids": "waf_rules",
    "xff": None, "asn_network": None, "sec_rule": None, "rl_name": None, "termination": None,
    "be_connect_time": None,
}

_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE

_AUTH = base64.b64encode(f"{OS_USER}:{OS_PASS}".encode()).decode()


def _http_json(method, url, body=None):
    """Send an HTTP request with auth headers and return parsed JSON."""
    data = json.dumps(body).encode() if body else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    req.add_header("osd-xsrf", "true")
    req.add_header("Authorization", f"Basic {_AUTH}")
    try:
        with urllib.request.urlopen(req, context=_CTX) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        err_body = e.read().decode()[:300]
        print(f"  ERROR {e.code}: {err_body}", file=sys.stderr)
        return None
    except urllib.error.URLError as e:
        print(f"  ERROR: {e}", file=sys.stderr)
        return None


def dash_req(method, path, body=None):
    return _http_json(method, f"{DASH_HOST}{path}", body)


def os_req(method, path, body=None):
    return _http_json(method, f"{OS_HOST}{path}", body)


def wait_for_dashboards():
    print("Waiting for OpenSearch Dashboards...", end=" ", flush=True)
    for _ in range(60):
        try:
            req = urllib.request.Request(f"{DASH_HOST}/api/status")
            req.add_header("Authorization", f"Basic {_AUTH}")
            with urllib.request.urlopen(req, context=_CTX, timeout=5) as resp:
                data = json.loads(resp.read().decode())
                if data.get("status", {}).get("overall", {}).get("state") == "green":
                    print("ready!")
                    return True
        except Exception:
            pass
        print(".", end="", flush=True)
        time.sleep(5)
    print("TIMEOUT", file=sys.stderr)
    return False


def find_index_pattern(title):
    import urllib.parse
    encoded = urllib.parse.quote(title)
    resp = dash_req("GET", f"/api/saved_objects/_find?type=index-pattern&search={encoded}&per_page=100")
    if not resp:
        return None
    for obj in resp.get("saved_objects", []):
        if obj["attributes"]["title"] == title:
            return obj["id"]
    return None


def create_index_pattern(title):
    """Create a Dashboards index pattern and return its id."""
    body = {
        "attributes": {
            "title": title,
            "timeFieldName": "@timestamp",
        }
    }
    resp = dash_req("POST", "/api/saved_objects/index-pattern", body)
    if not resp:
        return None
    print(f"  created index pattern: {title} -> {resp.get('id')}")
    return resp.get("id")


def template_field_types(name):
    """Flatten the mapping of index-templates/<name>.json to {field: type}."""
    with open(os.path.join(TEMPLATE_DIR, f"{name}.json")) as f:
        properties = json.load(f)["template"]["mappings"]["properties"]
    types = {}

    def walk(props, prefix):
        for key, spec in props.items():
            if "properties" in spec:
                walk(spec["properties"], f"{prefix}{key}.")
                continue
            types[prefix + key] = spec["type"]
            for sub, sub_spec in spec.get("fields", {}).items():
                types[f"{prefix}{key}.{sub}"] = sub_spec["type"]

    walk(properties, "")
    return types


# Map OpenSearch types to Dashboards field types
_TYPE_MAP = {
    "date": "date",
    "integer": "number", "long": "number", "float": "number",
    "double": "number", "short": "number", "byte": "number",
    "ip": "ip",
    "boolean": "boolean",
    "keyword": "string", "text": "string",
}


def populate_index_pattern_fields(pattern_title, pattern_id, template_names):
    """Write the field list of an index pattern into its saved object.

    OpenSearch Dashboards 3.x does NOT auto-populate the ``fields`` attribute
    when an index pattern is created via the Saved Objects API — the field
    list stays empty until a user opens the pattern in the UI. This causes
    visualizations referencing ``@timestamp`` (or any field) to fail with
    "Could not locate that index-pattern-field".

    The fields come from the index templates, plus whatever else the existing
    indices have. The templates win: right after an install or an upgrade
    there is no index yet that was made from them.
    """
    types = {}
    fc = os_req("GET", f"/{pattern_title}/_field_caps?fields=*")
    for name, caps in (fc or {}).get("fields", {}).items():
        os_type = next(iter(caps))
        # Objects are listed too, but only their sub-fields can be queried.
        if os_type not in ("object", "nested"):
            types[name] = os_type
    for template in template_names:
        types.update(template_field_types(template))

    fields = [
        {
            "name": name,
            "type": _TYPE_MAP.get(os_type, "string"),
            "esTypes": [os_type],
            "count": 0,
            "scripted": False,
            "searchable": True,
            "aggregatable": os_type != "text",
            "readFromDocValues": os_type != "text",
        }
        for name, os_type in sorted(types.items())
        # Dashboards does not support index-pattern fields that start with an
        # underscore (_id, _index, _source, ...) and will warn about them.
        if not name.startswith("_")
    ]

    # Fetch the current saved object, update its fields, PUT it back
    obj = dash_req("GET", f"/api/saved_objects/index-pattern/{pattern_id}")
    if not obj:
        return False
    attrs = obj["attributes"]
    attrs["fields"] = json.dumps(fields)
    if not dash_req("PUT", f"/api/saved_objects/index-pattern/{pattern_id}",
                    {"attributes": attrs}):
        return False
    print(f"  {pattern_title}: {len(fields)} fields populated")
    return True


# ---------------------------------------------------------------------------
# Saved object creators
# ---------------------------------------------------------------------------

def _find_saved_object(obj_type, title):
    """Find a saved object by type and exact title. Returns id or None."""
    import urllib.parse
    encoded = urllib.parse.quote(title)
    resp = dash_req("GET", f"/api/saved_objects/_find?type={obj_type}&search={encoded}&per_page=100")
    if not resp:
        return None
    for obj in resp.get("saved_objects", []):
        if obj["attributes"].get("title") == title:
            return obj["id"]
    return None


def _save_object(obj_type, label, title, body, old_title=None):
    """Create a saved object, or update the one with this title (or the title
    it had in an earlier version of this script). Returns its id."""
    existing = _find_saved_object(obj_type, title)
    if not existing and old_title:
        existing = _find_saved_object(obj_type, old_title)
    if existing:
        resp = dash_req("PUT", f"/api/saved_objects/{obj_type}/{existing}", body)
        print(f"  {label}: {title} -> {existing} ({'updated' if resp else 'update FAILED'})")
        return existing
    resp = dash_req("POST", f"/api/saved_objects/{obj_type}", body)
    oid = resp["id"] if resp else "?"
    print(f"  {label}: {title} -> {oid}")
    return oid


def _search_source(query):
    return {"searchSourceJSON": json.dumps({
        "query": {"query": query, "language": "kuery"},
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
        "filter": [],
    })}


def _index_reference(index_pattern_id):
    return [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
             "type": "index-pattern", "id": index_pattern_id}]


def any_of(field, values):
    """KQL for: the field has one of these values."""
    return f'{field}: ({" or ".join(json.dumps(v) for v in values)})'


def create_saved_search(title, description, query, index_pattern_id, columns, old_title=None):
    """Columns come after the time, which Discover always shows first."""
    return _save_object("search", "saved search", title, {
        "attributes": {
            "title": title,
            "description": description,
            "kibanaSavedObjectMeta": _search_source(query),
            "columns": columns,
            "sort": [["@timestamp", "desc"]],
        },
        "references": _index_reference(index_pattern_id),
    }, old_title)


def _fields_in_filter(node):
    """Everything in a filter (OpenSearch query DSL) that can be a field name."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "field":
                yield value
            elif key != "query":  # a keyword of the DSL
                yield key
            yield from _fields_in_filter(value)
    elif isinstance(node, list):
        for value in node:
            yield from _fields_in_filter(value)


def _old_fields_searched(source):
    """The old fields that a search looks for, in its query or its filters."""
    query = (source.get("query") or {}).get("query")
    found = re.findall(rf"(?<![\w.@\"-])({'|'.join(OLD_FIELDS)})\s*[:<>=]", query) \
        if isinstance(query, str) else []
    for item in source.get("filter") or []:
        found += _fields_in_filter({k: v for k, v in item.items() if k not in ("meta", "$state")})
    return [name for name in OLD_FIELDS if name in found]


def update_old_searches(index_pattern_id):
    """Replace columns with old field names in the saved searches of an index
    pattern. What they search for is left alone, as values can differ too:
    times were in milliseconds and are in seconds now."""
    resp = dash_req("GET", "/api/saved_objects/_find?type=search&per_page=1000")
    if not resp:
        print("  FAILED", file=sys.stderr)
        return
    nothing = True
    for obj in resp["saved_objects"]:
        if not any(ref["id"] == index_pattern_id and ref["name"].endswith("searchSourceJSON.index")
                   for ref in obj["references"]):
            continue
        attributes = obj["attributes"]
        title, columns = attributes["title"], attributes.get("columns") or []
        old = [name for name in columns if name in OLD_FIELDS]
        if old:
            nothing = False
            new = dict.fromkeys(OLD_FIELDS.get(name, name) for name in columns)
            sort = attributes.get("sort") or []
            if sort and isinstance(sort[0], str):
                sort = [sort]
            sort = [item for item in sort if item[0] not in OLD_FIELDS]
            ok = dash_req("PUT", f"/api/saved_objects/search/{obj['id']}", {"attributes": {
                "columns": [name for name in new if name],
                "sort": sort or [["@timestamp", "desc"]]}})
            changes = ", ".join(f"{name} -> {OLD_FIELDS[name] or 'removed'}" for name in old)
            print(f"  {title}: {changes}{'' if ok else ' FAILED'}")
        source = json.loads(attributes.get("kibanaSavedObjectMeta", {})
                            .get("searchSourceJSON") or "{}")
        searched = _old_fields_searched(source)
        if searched:
            nothing = False
            print(f"  {title}: please check, it searches for old fields: {', '.join(searched)}")
    if nothing:
        print("  none")


def create_panel(title, spec, old_title=None):
    """Create a Vega visualization from a spec of dashboard_panels.py."""
    vis_state = {
        "title": title,
        "type": "vega",
        "params": {"spec": json.dumps(spec, indent=2, ensure_ascii=False)},
        "aggs": [],
    }
    return _save_object("visualization", "visualization", title, {
        "attributes": {
            "title": title,
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": "",
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                "query": {"query": "", "language": "kuery"}, "filter": []})},
        },
        "references": [],
    }, old_title)


def create_dashboard(title, description, rows, old_title=None):
    """Create a dashboard from rows of (height, [(visualization id, width), ...]).

    The grid has 48 columns. The first row holds the headline numbers, which
    need no title.
    """
    grid, references, y = [], [], 0
    for height, row in rows:
        x = 0
        for vis_id, width in row:
            i = str(len(grid) + 1)
            grid.append({
                "panelIndex": i,
                "gridData": {"x": x, "y": y, "w": width, "h": height, "i": i},
                "type": "visualization",
                "panelRefName": f"panel_{i}",
                "embeddableConfig": {"hidePanelTitles": True} if y == 0 else {},
                # Dashboards' migrations crash on a panel without a version
                # (is640To720Panel).
                "version": "3.0.0",
            })
            references.append({"name": f"panel_{i}", "type": "visualization", "id": vis_id})
            x += width
        y += height
    return _save_object("dashboard", "dashboard", title, {
        "attributes": {
            "title": title,
            "description": description,
            "panelsJSON": json.dumps(grid),
            "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
            "version": 1,
            "timeRestore": False,
        },
        "references": references,
    }, old_title)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    if not wait_for_dashboards():
        sys.exit(1)

    # Find index pattern IDs
    print("Finding index patterns...")
    corex_pattern_id = find_index_pattern("corex-log-*")
    waf_pattern_id = find_index_pattern("waf-logs-*")
    mcp_pattern_id = find_index_pattern("mcp-events-*")

    if not corex_pattern_id:
        print("ERROR: index pattern 'corex-log-*' not found. Run setup-opensearch.sh first.",
              file=sys.stderr)
        sys.exit(1)
    if not waf_pattern_id:
        print("ERROR: index pattern 'waf-logs-*' not found. Run setup-opensearch.sh first.",
              file=sys.stderr)
        sys.exit(1)
    if not mcp_pattern_id:
        print("ERROR: index pattern 'mcp-events-*' not found. Run setup-opensearch.sh first.",
              file=sys.stderr)
        sys.exit(1)

    print(f"  corex-log-* -> {corex_pattern_id}")
    print(f"  waf-logs-* -> {waf_pattern_id}")
    print(f"  mcp-events-* -> {mcp_pattern_id}")

    combined_pattern_id = find_index_pattern("corex-log-*,waf-logs-*")
    if combined_pattern_id:
        print(f"  corex-log-*,waf-logs-* -> {combined_pattern_id}")
    else:
        print("  corex-log-*,waf-logs-* not found, creating...")
        combined_pattern_id = create_index_pattern("corex-log-*,waf-logs-*")

    # Populate index pattern field caches BEFORE creating visualizations.
    # Without this, Dashboards 3.x leaves the fields array empty and
    # visualizations fail with "Could not locate that index-pattern-field" or
    # "Saved field X is invalid for use with the Terms aggregation".
    print("\nPopulating index pattern fields...")
    for title, pid, templates in [
            ("corex-log-*", corex_pattern_id, ["corex-log"]),
            ("waf-logs-*", waf_pattern_id, ["waf-logs"]),
            ("mcp-events-*", mcp_pattern_id, ["mcp-events"]),
            ("corex-log-*,waf-logs-*", combined_pattern_id, ["corex-log", "waf-logs"])]:
        if pid:
            ok = populate_index_pattern_fields(title, pid, templates)
            if not ok:
                print(f"  {title}: FAILED", file=sys.stderr)

    # ---- Saved Searches ----
    print("\nCreating saved searches...")
    # Only columns that differ between the rows of a search and are rarely empty.
    # Everything else is one click away, in the expanded row.
    client = ["client_ip", "asn_org", "country_name", "city"]
    mcp = ["identity_name", "server_name", "method", "tool"]

    create_saved_search("4xx/5xx Errors", "HTTP 4xx and 5xx responses",
                        "status >= 400 and not session_time: *", corex_pattern_id,
                        ["status", "method", "host", "uri", *client, "upstream_status",
                         "waf_action"])
    create_saved_search("Slow Requests (>1s)", "Requests that took longer than 1 second",
                        "request_time > 1", corex_pattern_id,
                        ["request_time", "upstream_time", "method", "host", "uri", *client,
                         "upstream", "bytes"])
    # These use the definitions of the dashboard panels, to match their numbers.
    create_saved_search("WAF Blocked Requests",
                        "Requests stopped by a WAF rule, rate limit, ban or other protection",
                        any_of("action", panels.BLOCKING)
                        + " and not " + any_of("module", panels.NOT_WAF), waf_pattern_id,
                        ["action", "module", "rule_id", "msg", "host", "uri", *client])
    create_saved_search("Security Rule Hits", "Requests that matched a security rule",
                        'module: "rules"', waf_pattern_id,
                        ["action", "msg", "host", "uri", *client])

    # MCP Gateway saved searches
    refused = any_of("action", panels.MCP_REFUSED)
    create_saved_search("MCP Gateway Errors",
                        "MCP Gateway requests that failed. Refused requests are in "
                        "\"MCP Gateway Denied\".",
                        f"status: * and not {any_of('status', panels.MCP_OK)} and not {refused}",
                        mcp_pattern_id, ["status", "error", *mcp, "latency_ms"])
    create_saved_search("MCP Gateway Denied",
                        "MCP Gateway requests that were denied, blocked, rate limited, "
                        "not authenticated, or held for approval",
                        refused, mcp_pattern_id, ["action", "error", *mcp])
    create_saved_search("MCP Gateway DLP/Guardrail Hits",
                        "MCP Gateway requests that matched a DLP or guardrail rule",
                        "dlp_hits.rule: * or guardrail_hits.rule: * or "
                        + any_of("action", ["dlp_blocked", "guardrail_blocked", "blocked"]),
                        mcp_pattern_id,
                        ["action", "identity_name", "tool", "dlp_hits.rule", "dlp_hits.action",
                         "guardrail_hits.rule", "guardrail_hits.action"])
    create_saved_search("MCP Gateway Slow Requests (>1s)",
                        "MCP Gateway requests with latency > 1000ms",
                        "latency_ms > 1000", mcp_pattern_id,
                        ["latency_ms", *mcp, "bytes_out", "status"])

    # Correlation saved search: spans both indices
    if combined_pattern_id:
        create_saved_search(
            "Request Correlation (Requests + WAF)",
            "Combined view of request logs and WAF events, correlated by unique_id. "
            "Filter by unique_id to see the full request lifecycle: request log entry + all WAF events.",
            'unique_id: * and not unique_id: ""', combined_pattern_id,
            ["unique_id", *client, "host", "uri", "status", "module", "action", "rule_id",
             "msg"],
            old_title="Request Correlation (HAProxy + WAF)")

    print("\nUpdating other saved searches with old field names...")
    update_old_searches(corex_pattern_id)

    # Objects are found by title, so a renamed one needs its old title to be
    # updated instead of left behind.

    print("\nCreating request visualizations...")
    create_dashboard("CoreX Request Overview", "Traffic, errors and response times", [
        (6, [(create_panel("Request Summary", panels.request_summary()), 48)]),
        (13, [(create_panel("Requests Over Time", panels.request_timeline()), 24),
              (create_panel("Response Time", panels.request_latency(),
                            old_title="Avg Response Time"), 24)]),
        (17, [(create_panel("Status Codes", panels.request_statuses(),
                            old_title="Status Code Distribution"), 16),
              (create_panel("Top Hosts", panels.request_hosts()), 16),
              (create_panel("Top Countries", panels.request_countries()), 16)]),
        (18, [(create_panel("Top Client IPs", panels.request_clients()), 24),
              (create_panel("Top ASN Organizations", panels.request_networks()), 24)]),
        (18, [(create_panel("Top Request Paths", panels.request_paths()), 48)]),
    ], old_title="CoreX HAProxy Overview")

    print("\nCreating WAF visualizations...")
    create_dashboard("CoreX WAF Overview", "Requests that the WAF and other protections flagged", [
        (6, [(create_panel("WAF Summary", panels.waf_summary()), 48)]),
        (16, [(create_panel("WAF Blocked vs. Detected", panels.waf_timeline(),
                            old_title="WAF Events Over Time"), 32),
              (create_panel("WAF Attack Categories", panels.waf_categories(),
                            old_title="WAF Events by Message"), 16)]),
        (18, [(create_panel("Top WAF Rules", panels.waf_rules()), 16),
              (create_panel("Top WAF Paths", panels.waf_paths()), 16),
              (create_panel("Top WAF Source IPs", panels.waf_clients(),
                            old_title="Top WAF Client IPs"), 16)]),
        (12, [(create_panel("WAF Severity", panels.waf_severity(),
                            old_title="WAF Actions"), 16),
              (create_panel("WAF Events by Protection", panels.waf_modules(),
                            old_title="WAF Events by Module"), 16),
              (create_panel("Top WAF Hosts", panels.waf_hosts()), 16)]),
        (17, [(create_panel("Top WAF Countries", panels.waf_countries()), 16),
              (create_panel("When Attacks Happen", panels.waf_heatmap()), 32)]),
    ])

    print("\nCreating MCP Gateway visualizations...")
    create_dashboard("MCP Gateway Overview", "Calls to MCP servers, refusals and latency", [
        (6, [(create_panel("MCP Summary", panels.mcp_summary(),
                           old_title="MCP Status Distribution"), 48)]),
        (13, [(create_panel("MCP Requests Over Time", panels.mcp_timeline()), 24),
              (create_panel("MCP Latency", panels.mcp_latency(),
                            old_title="MCP Avg Latency"), 24)]),
        (15, [(create_panel("Top MCP Tools", panels.mcp_tools()), 16),
              (create_panel("Top MCP Servers", panels.mcp_servers()), 16),
              (create_panel("Top MCP Identities", panels.mcp_identities()), 16)]),
        (14, [(create_panel("MCP Methods", panels.mcp_methods(),
                            old_title="MCP Method Distribution"), 16),
              (create_panel("MCP Decisions", panels.mcp_actions(),
                            old_title="MCP Action Distribution"), 16),
              (create_panel("Slowest MCP Tools", panels.mcp_slowest_tools(),
                            old_title="MCP Latency by Tool"), 16)]),
    ])

    print("\nDashboard setup complete!")
    print(f"  Dashboards URL: {DASH_HOST}/app/dashboards")


if __name__ == "__main__":
    main()
