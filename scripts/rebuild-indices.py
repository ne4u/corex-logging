#!/usr/bin/env python3
"""
Rebuild daily indices that still have an old field mapping.

An index template only applies to indices created after it. Dashboard panels
that need a field an older index maps differently stay empty for its days, or
show "Text fields are not optimised for operations that require ...".

Without arguments this lists such indices and changes nothing. With the names
of indices it rebuilds them from the current template, keeping name and logs:

  1. copy the index to rebuild-<name>, and check that the copy is complete
  2. delete the index and create it again with the current mapping
  3. copy the logs back, check again, and delete rebuild-<name>

If it is interrupted, run it again with the same names: it picks up where it
stopped. Run setup-opensearch.sh first, to install the current templates.

The index of today (UTC) can be rebuilt while logs come in. A log that arrives
in the instant between the last check and the deletion is lost. To rule that
out, or if there are too many logs for the copy to catch up, rebuild it after
midnight UTC.

Usage:
  OPENSEARCH_ADMIN_PASSWORD=YourPassword ./scripts/rebuild-indices.py
  OPENSEARCH_ADMIN_PASSWORD=YourPassword ./scripts/rebuild-indices.py corex-log-2026.12.26 waf-logs-2026.12.26
"""
import argparse
import base64
import fnmatch
import glob
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request

OS_HOST = os.environ.get("OS_HOST", "https://localhost:9200")
OS_USER = os.environ.get("OS_USER", "admin")
OS_PASS = os.environ.get("OPENSEARCH_ADMIN_PASSWORD")

TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index-templates")
PREFIX = "rebuild-"  # must not match the index patterns, or logs would count twice

# OpenSearch uses bundled demo certificates.
_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE


def request(method, path, body=None, ok=()):
    """Send a request and return the answer, or None for an error type in ok."""
    req = urllib.request.Request(f"{OS_HOST}{path}", method=method,
                                 data=json.dumps(body).encode() if body else None)
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization",
                   "Basic " + base64.b64encode(f"{OS_USER}:{OS_PASS}".encode()).decode())
    try:
        with urllib.request.urlopen(req, context=_CTX) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        text = e.read().decode(errors="replace")
        try:
            kind = json.loads(text)["error"]["type"]
        except (ValueError, KeyError, TypeError):
            kind = None
        if kind in ok:
            return None
        raise SystemExit(f"HTTP {e.code} for {method} {path}: {text[:500]}") from e
    except urllib.error.URLError as e:
        raise SystemExit(f"Cannot reach {OS_HOST}: {e.reason}") from e


def load_templates():
    """The templates of this repo, by name."""
    templates = {}
    for path in sorted(glob.glob(os.path.join(TEMPLATE_DIR, "*.json"))):
        with open(path) as f:
            templates[os.path.splitext(os.path.basename(path))[0]] = json.load(f)
    return templates


def field_types(mappings, prefix=""):
    """{"uri": "text", "uri.path": "keyword", ...}, and the multi-fields in it."""
    types, multi = {}, set()
    for name, field in mappings.get("properties", {}).items():
        path = prefix + name
        types[path] = field.get("type", "object")
        for sub, definition in field.get("fields", {}).items():
            types[f"{path}.{sub}"] = definition["type"]
            multi.add(f"{path}.{sub}")
        sub_types, sub_multi = field_types(field, f"{path}.")
        types.update(sub_types)
        multi |= sub_multi
    return types, multi


def outdated_fields(mappings, template):
    """Fields that the index has, but not the way the template maps them."""
    have, _ = field_types(mappings)
    want, multi = field_types(template["template"]["mappings"])
    return [path for path, kind in want.items()
            if (path in have and have[path] != kind)
            or (path in multi and path not in have and path.rpartition(".")[0] in have)]


def get_mappings(name):
    """The mappings of an index, or None if there is no such index."""
    answer = request("GET", f"/{name}/_mapping", ok=("index_not_found_exception",))
    if answer is None:
        return None
    if list(answer) != [name]:
        raise SystemExit(f"{name} is an alias or data stream, not an index")
    return answer[name]["mappings"]


def count(name):
    request("POST", f"/{name}/_refresh")
    return request("GET", f"/{name}/_count")["count"]


def copy(source, dest, keep=False, since=None):
    """Copy all logs, or those since a time in epoch milliseconds. With keep,
    leave those alone that dest already has."""
    query = {"range": {"@timestamp": {"gte": since, "format": "epoch_millis"}}} \
        if since else {"match_all": {}}
    answer = request("POST", "/_reindex?refresh=true", {
        "conflicts": "proceed",
        "source": {"index": source, "query": query},
        "dest": {"index": dest, "op_type": "create" if keep else "index"}})
    done = answer["created"] + answer["updated"] + (answer["version_conflicts"] if keep else 0)
    if answer["failures"] or answer["timed_out"] or done != answer["total"]:
        raise SystemExit(f"Copying {source} to {dest} failed after {done} of {answer['total']} "
                         f"logs. Nothing was deleted from {source}.\n"
                         f"{json.dumps(answer['failures'][:3], indent=2)}")
    return answer["total"]


def rebuild(name, template):
    """Rebuild an index. Returns whether it has the current mapping now."""
    temp = PREFIX + name
    body = {key: template["template"][key] for key in ("settings", "mappings")}
    mappings = get_mappings(name)
    unfinished = get_mappings(temp) is not None

    if mappings is None and not unfinished:
        raise SystemExit(f"There is no index {name}")
    if mappings is not None and not outdated_fields(mappings, template) and not unfinished:
        print(f"{name}: already has the current mapping")
        return True

    if mappings is not None and outdated_fields(mappings, template):
        if not unfinished:
            request("PUT", f"/{temp}", body)
        print(f"{name}: copying to {temp}")
        started = time.time()
        copy(name, temp)
        deadline = time.time() + 60
        # Catch up with the logs that came in meanwhile. Only the recent ones,
        # so that hardly any more come in until the next check. If a log is
        # missing for another reason, the numbers never match.
        while count(temp) < count(name):
            if time.time() > deadline:
                print(f"{name}: not rebuilt, the copy does not catch up with the logs coming in. "
                      "The index is unchanged. Try again after midnight UTC.", file=sys.stderr)
                return False
            copy(name, temp, keep=True, since=int((started - 600) * 1000))
        request("DELETE", f"/{name}")

    # A log that comes in now also creates the index, from the installed template.
    request("PUT", f"/{name}", body, ok=("resource_already_exists_exception",))
    if outdated_fields(get_mappings(name), template):
        raise SystemExit(f"{name} was created with an old mapping again. "
                         f"All its logs are in {temp}; run setup-opensearch.sh, then this again.")
    copied = copy(temp, name, keep=True)
    request("DELETE", f"/{temp}")
    print(f"{name}: rebuilt with {copied:,} logs")
    return True


def list_outdated(templates):
    found = []
    for template in templates.values():
        for pattern in template["index_patterns"]:
            indices = request("GET", f"/{pattern}/_mapping")
            leftovers = request("GET", f"/{PREFIX}{pattern}/_mapping")
            for name in sorted(set(indices) | {n[len(PREFIX):] for n in leftovers}):
                fields = outdated_fields(indices[name]["mappings"], template) \
                    if name in indices else []
                if PREFIX + name in leftovers:
                    found.append((name, "rebuild was interrupted"))
                elif fields:
                    more = f" and {len(fields) - 4} more" if len(fields) > 4 else ""
                    found.append((name, f"{count(name):,} logs, outdated: "
                                        f"{', '.join(fields[:4])}{more}"))
    if not found:
        print("All indices have the current mapping.")
        return
    print("Indices with an old mapping:")
    for name, why in found:
        print(f"  {name}  ({why})")
    print("\nTo rebuild some of them, pass their names.")


def main():
    parser = argparse.ArgumentParser(
        description="Rebuild daily indices that still have an old field mapping")
    parser.add_argument("indices", nargs="*", metavar="INDEX",
                        help="Indices to rebuild (default: list the outdated ones)")
    args = parser.parse_args()
    if not OS_PASS:
        raise SystemExit("Error: OPENSEARCH_ADMIN_PASSWORD must be set")

    templates = load_templates()
    if not args.indices:
        list_outdated(templates)
        return 0

    # Check all names before changing anything.
    jobs = []
    for name in args.indices:
        key = next((k for k, t in templates.items() if any(
            fnmatch.fnmatchcase(name, p) for p in t["index_patterns"])), None)
        if not key or not re.fullmatch(r"[a-z0-9._-]+", name):
            raise SystemExit(f"{name!r} is not the name of a corex-log, waf-logs or "
                             "mcp-events index")
        installed = request("GET", f"/_index_template/{key}", ok=("resource_not_found_exception",))
        if not installed or field_types(templates[key]["template"]["mappings"]) != field_types(
                installed["index_templates"][0]["index_template"]["template"].get("mappings", {})):
            raise SystemExit(f"The installed index template {key} is not the current one. "
                             "Run setup-opensearch.sh first.")
        jobs.append((name, templates[key]))
    return 0 if all([rebuild(name, template) for name, template in jobs]) else 1


if __name__ == "__main__":
    sys.exit(main())
