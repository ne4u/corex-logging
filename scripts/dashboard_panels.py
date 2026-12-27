"""
Vega specs of the dashboard panels that setup-dashboards.py creates.

The WAF panels follow Metrics -> WAF in the coreX Platform and count the same way,
so the two can be compared:

  - They count requests (distinct unique_id), not events: one request can
    cause several.
  - A request is "blocked" if any of its events stopped it, and "detected" if
    a rule matched but it was let through.
  - The CRS rules 949xxx, 959xxx and 980xxx only add up the scores of other
    rules, so they are left out of rules and attack categories.
  - Agent governance and business logic events are not WAF events.

Every panel follows the time range, search bar and filters of the dashboard.
Clicking a row of a list adds a filter, dragging across a chart over time
zooms in. Text has no color of its own, so it suits the light and dark theme.
"""
import json

REQUESTS = "corex-log-*"
WAF = "waf-logs-*"
MCP = "mcp-events-*"

# These stay distinguishable for color-blind readers, next to each other in
# this order, on the light and on the dark theme.
BLUE = "#338ced"
AQUA = "#00a888"
AMBER = "#d28e05"
RED = "#dc3c3d"
GREEN = "#0aac23"
GRAY = "#8a8f98"
# One hue from light to dark, for p50 < p95 < p99.
BLUES = ("#84b9f3", "#338ced", "#1757ac")

DIM = 0.7  # opacity of secondary text
# The fonts of Dashboards itself.
FONT = "'Source Sans 3', -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"
MONO = "'Source Code Pro', Menlo, Consolas, monospace"


# ---------------------------------------------------------------------------
# Queries
# ---------------------------------------------------------------------------

# "denied" and "blocked" are what the Coraza SPOA logged before Angie.
BLOCKING = ["deny", "denied", "blocked", "drop", "redirect", "challenge"]
DETECTED = ["pass", "allow"]

WAF_FILTER = [{"terms": {"action": BLOCKING + DETECTED}}]
NOT_WAF = ["governance", "logic"]
WAF_EXCLUDE = [{"terms": {"module": NOT_WAF}}]

RULE_ID = "detail.rules.rule_id"
_SCORING = "(949|959|980)[0-9]{3}"
IS_RULE = {"bool": {"must_not": [{"term": {RULE_ID: ""}}, {"regexp": {RULE_ID: _SCORING}}]}}

# OWASP CRS numbers its rule files: 942xxx is SQL injection, and so on.
_CRS = [
    ("sqli", "SQL injection", "942"),
    ("xss", "Cross-site scripting", "941"),
    ("rce", "Remote code execution", "932"),
    ("lfi", "Local file inclusion", "930"),
    ("rfi", "Remote file inclusion", "931"),
    ("php", "PHP injection", "933"),
    ("nodejs", "Node.js injection", "934"),
    ("java", "Java injection", "944"),
    ("session", "Session fixation", "943"),
    ("protocol", "Protocol violations", "911|920|921|922"),
    ("scanner", "Scanners and bots", "913"),
]
_KNOWN = "|".join(files for _, _, files in _CRS)
CATEGORIES = [(key, label, f"({files})[0-9]{{3}}") for key, label, files in _CRS] + [
    ("other", "Other CRS rules", f"9[0-9]{{5}}&~(({_KNOWN}|949|959|980)[0-9]{{3}})"),
    ("custom", "Custom rules", "[^9].*|9.{0,4}|9.{6,}"),
]

SEVERITIES = [
    ("EMERGENCY", "Emergency", "0", RED),
    ("ALERT", "Alert", "1", RED),
    ("CRITICAL", "Critical", "2", RED),
    ("ERROR", "Error", "3", "#f18a59"),
    ("WARNING", "Warning", "4", AMBER),
    ("NOTICE", "Notice", "5", BLUE),
    ("INFO", "Info", "6", GRAY),
    ("DEBUG", "Debug", "7", GRAY),
]

MODULES = {
    "waf": "WAF rules",
    "rules": "Security rules",
    "ratelimit": "Rate limits",
    "bans": "Bans",
    "policy": "Access policies",
    "armor": "API Armor",
    "req_fp": "Request fingerprints",
    "leak_watch": "Leak Watch",
}

# What the MCP gateway logs as the action of a request it did not let through,
# and as the status of one that went well. Any other status is a failure, such
# as "upstream_error" or "invalid_session".
MCP_REFUSED = ["deny", "dlp_blocked", "guardrail_blocked", "blocked", "auth_failed",
               "rate_limited", "ip_rate_limited", "approval_pending"]
MCP_OK = ["ok", "accepted"]


def _unique(field, precision=3000):
    return {"cardinality": {"field": field, "precision_threshold": precision}}


def _flagged(precision=3000):
    """Requests with a WAF event, and how many of them were blocked."""
    n = _unique("unique_id", precision)
    return {"n": n, "blocked": {"filter": {"terms": {"action": BLOCKING}}, "aggs": {"n": n}}}


def _range(gte=None, lt=None):
    bounds = {k: v for k, v in (("gte", gte), ("lt", lt)) if v is not None}
    return {"range": {"status": bounds}}


# Sub-aggregations that split requests by what became of them.
HTTP_SPLIT = {
    "redirect": {"filter": _range(300, 400)},
    "client": {"filter": _range(400, 500)},
    "server": {"filter": _range(500)},
}
_REFUSED = {"terms": {"action": MCP_REFUSED}}
MCP_SPLIT = {
    "refused": {"filter": _REFUSED},
    "failed": {"filter": {"bool": {"filter": [{"exists": {"field": "status"}}],
                                   "must_not": [_REFUSED, {"terms": {"status": MCP_OK}}]}}},
}


def _top_terms(field, size=10, **params):
    # Unset values are logged as "", except for IP addresses.
    if field not in ("client_ip", "status"):
        params["exclude"] = [""]
    # Each shard, so each day, only reports its own top values. By default that
    # is 25, which loses the days on which a value was less common.
    return {"field": field, "size": size, "shard_size": 200, **params}


def _percentiles(field, percents=(95,)):
    return {"percentiles": {"field": field, "percents": list(percents)}}


def _time_buckets(aggs, interval=None):
    return {
        "date_histogram": {
            "field": "@timestamp",
            "interval": interval or {"%autointerval%": 60},
            "min_doc_count": 0,
            "extended_bounds": {"min": {"%timefilter%": "min"}, "max": {"%timefilter%": "max"}},
        },
        "aggs": aggs,
    }


def _window(aggs):
    """Wrap aggs so that the answer also says which time range it is for."""
    return {"window": {
        "filter": {"match_all": {}},
        "meta": {"from": {"%timefilter%": "min"}, "to": {"%timefilter%": "max"}},
        "aggs": aggs,
    }}


# ---------------------------------------------------------------------------
# Shared pieces of a spec
# ---------------------------------------------------------------------------

def _spec(index, aggs, filters=(), exclude=(), time_range=None, **parts):
    """A Vega spec whose data set "raw" is one row with the answer to aggs, or
    no row as long as there is no index: OpenSearch then answers without any."""
    parts["data"] = [{
        "name": "raw",
        "url": {"index": index, "body": {
            "size": 0,
            "query": {"bool": {
                "must": ["%dashboard_context-must_clause%"],
                "filter": ["%dashboard_context-filter_clause%",
                           time_range or {"range": {"@timestamp": {"%timefilter%": True}}},
                           *filters],
                "must_not": ["%dashboard_context-must_not_clause%", *exclude],
            }},
            "aggs": aggs,
        }},
        "transform": [{"type": "filter", "expr": "datum.aggregations"}] + [
            {"type": "formula", "as": name, "expr": f"datum.aggregations.{name}"}
            for name in aggs],
    }] + parts.get("data", [])
    return {
        "$schema": "https://vega.github.io/schema/vega/v5.json",
        "autosize": {"type": "fit", "contains": "padding"},
        "padding": {"left": 8, "right": 8, "top": 4, "bottom": 4},
        "config": {"axis": {"labelFont": FONT, "labelFontSize": 12},
                   "legend": {"labelFont": FONT, "labelFontSize": 13}},
        **parts,
    }


def _text(x, y, text, **props):
    """Encoding of a text mark. x, y and text are Vega expressions."""
    enc = {"x": {"signal": x}, "y": {"signal": y}, "text": {"signal": text},
           "baseline": {"value": "middle"}, "fontSize": {"value": 13},
           "font": {"value": FONT}}
    for key, value in props.items():
        enc[key] = value if isinstance(value, dict) else {"value": value}
    return {"update": enc}


def _most(source, field, least=1):
    """A data set with the largest value of a field, and the domain of a scale
    up to it. The domain also works without any rows, where Vega would warn."""
    return ({"name": "most", "source": source, "transform": [
                {"type": "aggregate", "ops": ["max"], "fields": [field], "as": ["n"]}]},
            {"signal": f"[0, max({least}, data('most')[0] ? data('most')[0].n : 0)]"})


def _empty_note(rows):
    """Says so when the data set has no rows, instead of an empty panel."""
    return {"type": "text", "interactive": False, "encode": _text(
        "width / 2", "height / 2", f"length(data('{rows}')) ? '' : "
        "length(data('raw')) ? 'No data in this time range' : 'No data yet'",
        align="center", fontSize=14, fillOpacity=DIM)}


def _number(expr):
    return f"({expr} < 100000 ? format({expr}, ',') : format({expr}, '.3~s'))"


def _duration(ms):
    return f"({ms} < 1000 ? format({ms}, ',.0f') + ' ms' : format({ms} / 1000, ',.2~f') + ' s')"


def _bytes(expr):
    return f"replace(format({expr}, '.3~s'), regexp('([a-zA-Z]?)$'), ' $1B')"


def _name(key, names):
    """The name of a key, or the key itself. Vega has no lookup by variable."""
    return "".join(f"{key} == {json.dumps(k)} ? {json.dumps(v)} : "
                   for k, v in names.items()) + key


def _share(part, whole, digits=1):
    return f"({whole} ? format({part} / {whole}, '.{digits}~%') : '0%')"


# ---------------------------------------------------------------------------
# Panel types
# ---------------------------------------------------------------------------

def _tiles(index, aggs, tiles, **query):
    """A row of headline numbers. A tile is (label, value, note, arrow): Vega
    expressions over the row "datum" of raw, except for the label. The arrow
    is 1 (up, bad), -1 (down, good), 2 / -2 (up / down, neither) or 0."""
    items = ", ".join(
        f"{{label: {json.dumps(label)}, value: {value}, note: {note}, arrow: {arrow}}}"
        for label, value, note, arrow in tiles)
    x = f"(datum.i - 1) * width / {len(tiles)} + 8"
    limit = {"signal": f"width / {len(tiles)} - 24"}
    return _spec(index, aggs, **query, data=[{
        "name": "tiles", "source": "raw", "transform": [
            {"type": "formula", "as": "t", "expr": f"[{items}]"},
            {"type": "flatten", "fields": ["t"]},
            {"type": "window", "ops": ["row_number"], "as": ["i"]},
        ],
    }], marks=[
        {"type": "rule", "from": {"data": "tiles"}, "encode": {"update": {
            "x": {"signal": f"(datum.i - 1) * width / {len(tiles)} - 4"},
            "y": {"signal": "height * 0.1"}, "y2": {"signal": "height * 0.9"},
            "stroke": {"value": GRAY}, "strokeOpacity": {"signal": "datum.i > 1 ? 0.3 : 0"}}}},
        {"type": "text", "from": {"data": "tiles"}, "encode": _text(
            x, "height / 2 - 28", "datum.t.label", fillOpacity=DIM, limit=limit)},
        {"type": "text", "from": {"data": "tiles"}, "encode": _text(
            x, "height / 2", "datum.t.value", fontSize=28, fontWeight=700, limit=limit)},
        {"type": "text", "from": {"data": "tiles"}, "encode": _text(
            x, "height / 2 + 28", "datum.t.arrow > 0 ? '▲' : datum.t.arrow < 0 ? '▼' : ''",
            fontSize=10, fill={"signal": f"datum.t.arrow == 1 ? '{RED}' : "
                                         f"datum.t.arrow == -1 ? '{GREEN}' : '{GRAY}'"})},
        {"type": "text", "from": {"data": "tiles"}, "encode": _text(
            f"{x} + (datum.t.arrow ? 14 : 0)", "height / 2 + 28", "datum.t.note",
            fontSize=12, fillOpacity=DIM, limit=limit)},
        _empty_note("tiles"),
    ])


def _over_time(index, aggs, series, marks, y_domain, y_label, tooltip_value, **query):
    """Axes, legend, tooltip and drag-to-zoom that charts over time share.

    series is [(label, color, value)], value being an expression over the time
    bucket "datum.b". The marks draw the data set "points": one row for each
    bucket and series, with key (the time), s (label), o (order) and v.
    """
    items = ", ".join(f"{{s: {json.dumps(label)}, o: {i}, v: {value}}}"
                      for i, (label, _, value) in enumerate(series))
    tooltip = ", ".join(f"{json.dumps(label)}: {tooltip_value(f'({value})')}"
                        for label, _, value in series)
    span = "data('raw')[0].window.meta"
    time_range = f"length(data('raw')) ? [{span}.from, {span}.to] : [now() - 36e5, now()]"
    most, y_scale = _most("points", y_domain, 4)  # for steps of whole numbers
    return _spec(
        index, _window({"time": _time_buckets(aggs)}), **query,
        signals=[
            {"name": "step", "update": "length(data('buckets')) > 1 ? data('buckets')[1].key - "
                                       "data('buckets')[0].key : 60000"},
            {"name": "drag", "value": [0, 0], "on": [
                {"events": "@hover:pointerdown", "update": "[x(), x()]"},
                {"events": "[@hover:pointerdown, window:pointerup] > window:pointermove",
                 "update": "[drag[0], clamp(x(), 0, width)]"}]},
            {"name": "dragging", "value": False, "on": [
                {"events": "@hover:pointerdown", "update": "true"},
                {"events": "window:pointerup", "update": "false"}]},
            {"name": "zoom", "value": None, "on": [
                {"events": {"signal": "dragging"},
                 "update": "!dragging && abs(drag[1] - drag[0]) > 5 ? "
                           "opensearchDashboardsSetTimeFilter(invert('x', min(drag[0], drag[1])), "
                           "invert('x', max(drag[0], drag[1]))) : null"}]},
        ],
        data=[
            {"name": "buckets", "source": "raw", "transform": [
                {"type": "flatten", "fields": ["window.time.buckets"], "as": ["b"]},
                {"type": "formula", "as": "key", "expr": "datum.b.key"},
                {"type": "formula", "as": "row", "expr": f"[{items}]"}]},
            {"name": "points", "source": "buckets", "transform": [
                {"type": "flatten", "fields": ["row"]},
                {"type": "formula", "as": "s", "expr": "datum.row.s"},
                {"type": "formula", "as": "o", "expr": "datum.row.o"},
                {"type": "formula", "as": "v", "expr": "datum.row.v"},
                {"type": "filter", "expr": "isValid(datum.v)"},
                {"type": "stack", "groupby": ["key"], "field": "v", "sort": {"field": "o"}}]},
            {"name": "drawn", "source": "points",
             "transform": [{"type": "filter", "expr": "datum.v > 0"}]},
            most,
        ],
        scales=[
            {"name": "x", "type": "time", "range": "width",
             "domain": {"signal": time_range}},
            {"name": "y", "type": "linear", "range": "height", "nice": 4, "zero": True,
             "domain": y_scale},
            {"name": "color", "type": "ordinal", "domain": [label for label, _, _ in series],
             "range": [color for _, color, _ in series]},
        ],
        axes=[
            {"orient": "left", "scale": "y", "tickCount": 4, "grid": True, "domain": False,
             "ticks": False, "labelPadding": 6, "gridColor": GRAY, "gridOpacity": 0.25,
             "encode": {"labels": {"update": {"text": {"signal": y_label}}}}},
            {"orient": "bottom", "scale": "x", "tickCount": {"signal": "ceil(width / 90)"},
             "labelOverlap": True, "labelFlush": True, "domainColor": GRAY, "domainOpacity": 0.5,
             "tickColor": GRAY, "tickOpacity": 0.5},
        ],
        legends=[{"fill": "color", "orient": "top", "direction": "horizontal",
                  "symbolType": "square", "symbolSize": 90, "symbolStrokeWidth": 0,
                  "columnPadding": 16, "offset": 8}],
        marks=[
            {"type": "group", "clip": True, "encode": {"update": {
                "width": {"signal": "width"}, "height": {"signal": "height"}}},
             "marks": marks + [
                 {"name": "hover", "type": "rect", "from": {"data": "buckets"}, "encode": {
                     "update": {
                         "x": {"scale": "x", "field": "key"},
                         "x2": {"scale": "x", "signal": "datum.key + step"},
                         "y": {"value": 0}, "y2": {"signal": "height"},
                         "fill": {"value": GRAY}, "fillOpacity": {"value": 0},
                         "cursor": {"value": "crosshair"},
                         "tooltip": {"signal": "{title: timeFormat(datum.key, '%a %b %d, %H:%M'), "
                                               + tooltip + "}"}},
                     "hover": {"fillOpacity": {"value": 0.18}}}},
                 {"type": "rect", "interactive": False, "encode": {"update": {
                     "x": {"signal": "drag[0]"}, "x2": {"signal": "drag[1]"},
                     "y": {"value": 0}, "y2": {"signal": "height"},
                     "fill": {"value": GRAY},
                     "fillOpacity": {"signal": "dragging ? 0.3 : 0"}}}},
             ]},
            _empty_note("drawn"),
        ])


def _stacked_columns(index, aggs, series, **query):
    """How many over time, split into a few parts."""
    return _over_time(index, aggs, series, [
        {"type": "rect", "from": {"data": "drawn"}, "encode": {"update": {
            "x": {"scale": "x", "field": "key"},
            # A gap between columns, unless they are too thin for one.
            "x2": {"scale": "x", "signal": "datum.key + step",
                   "offset": {"signal": "scale('x', step) - scale('x', 0) > 5 ? -2 : 0"}},
            "y": {"scale": "y", "field": "y0"}, "y2": {"scale": "y", "field": "y1"},
            "fill": {"scale": "color", "field": "s"}}}},
    ], "y1", "format(datum.value, '~s')", _number, **query)


def _latency_lines(index, field, to_ms, **query):
    """Median, p95 and p99 over time."""
    def value(percent):
        path = f"datum.b.p.values['{percent}.0']"
        return f"isValid({path}) ? {path} * {to_ms} : null"

    series = [(label, color, value(p)) for (label, p), color in
              zip((("Median", 50), ("p95", 95), ("p99", 99)), BLUES)]
    middle = {"scale": "x", "signal": "datum.key + step / 2"}
    return _over_time(index, {"p": _percentiles(field, (50, 95, 99))}, series, [
        {"type": "group",
         "from": {"facet": {"name": "line", "data": "drawn", "groupby": "s"}},
         "marks": [{"type": "line", "from": {"data": "line"}, "encode": {"update": {
             "x": middle, "y": {"scale": "y", "field": "v"},
             "stroke": {"scale": "color", "field": "s"}, "strokeWidth": {"value": 2},
             "strokeJoin": {"value": "round"}}}}]},
        # A bucket on its own has no line to it.
        {"type": "symbol", "from": {"data": "drawn"}, "encode": {"update": {
            "x": middle, "y": {"scale": "y", "field": "v"}, "size": {"value": 40},
            "fill": {"scale": "color", "field": "s"},
            "opacity": {"signal": "length(data('drawn')) < 30 ? 1 : 0"}}}},
    ], "v", _duration("datum.value"),
        lambda v: f"(isValid({v}) ? {_duration(v)} : '–')", **query)


def _ranking(index, aggs, header, label, total, parts=(), columns=(), buckets=None, items=None,
             note=None, color=f"'{BLUE}'", click=None, click_label=None, rows=10, mono=False,
             ranked=True, total_name="Requests", show_total=True, **query):
    """Ranked rows: a name, a bar and its figures.

    The rows are the buckets at a path in the answer, or a list of items:
    (values, path) pairs, for which "datum.b" is values plus the bucket as "a".
    parts is [(label, color, value)]: how much of the total to color
    differently, each with a column. The rest of the bar has the row's color.
    columns is [(label, value)]: more figures, as text. All are expressions.
    The total has a column, or with show_total=False is only in the tooltip.
    """
    if buckets:
        source = [{"type": "flatten", "fields": [buckets], "as": ["b"]}]
    else:
        entries = ", ".join(
            f"{{{', '.join(f'{k}: {json.dumps(v)}' for k, v in values.items())}, a: datum.{path}}}"
            for values, path in items)
        source = [{"type": "formula", "as": "b", "expr": f"[{entries}]"},
                  {"type": "flatten", "fields": ["b"]}]
    fields = {"label": label, "note": note or "''", "color": color, "total": total}
    fields.update({f"part{i}": value for i, (_, _, value) in enumerate(parts)})
    fields.update({f"col{i}": value for i, (_, value) in enumerate(columns)})

    heads = [(name, _number(f"datum.part{i}"), swatch)
             for i, (name, swatch, _) in enumerate(parts)]
    heads += [(name, f"datum.col{i}", None) for i, (name, _) in enumerate(columns)]
    if show_total:
        heads.insert(0, (total_name, _number("datum.total"), None))
    col = 66
    names = f"width - {len(heads) * col}"
    top = 24
    row = f"min({41 if note else 34}, (height - {top}) / {rows})"
    y = f"{top} + (datum.i - 1) * rowHeight"
    font = {"font": MONO} if mono else {}

    tooltip = ["title: datum.label"] + (["Detail: datum.note"] if note else [])
    tooltip += [f"{json.dumps(name)}: {value}" for name, value, _ in heads]
    if total_name and not show_total:
        tooltip.append(f"{total_name}: {_number('datum.total')}")
    row_mark = {
        "x": {"value": -4}, "x2": {"signal": "width + 4"},
        "y": {"signal": y}, "height": {"signal": "rowHeight"},
        "cornerRadius": {"value": 3}, "fill": {"value": GRAY}, "fillOpacity": {"value": 0},
        "tooltip": {"signal": f"{{{', '.join(tooltip)}}}"},
    }
    signals = [{"name": "rowHeight", "update": row}]
    if click:
        row_mark["cursor"] = {"value": "pointer"}
        signals.append({"name": "picked", "value": None, "on": [{
            "events": "@row:click",
            "update": f"opensearchDashboardsAddFilter({click}, '{index}', "
                      f"{click_label or 'datum.label'})"}]})

    marks = [
        {"type": "text", "interactive": False,
         "encode": _text("0", "8", json.dumps(header), fontSize=12, fillOpacity=DIM)},
        {"name": "row", "type": "rect", "from": {"data": "rows"},
         "encode": {"update": row_mark, "hover": {"fillOpacity": {"value": 0.14}}}},
        {"type": "text", "from": {"data": "rows"}, "interactive": False, "encode": _text(
            "0", f"{y} + 10", "datum.label", limit={"signal": f"{names} - 8"}, **font)},
    ]
    if note:
        marks.append({"type": "text", "from": {"data": "rows"}, "interactive": False,
                      "encode": _text("0", f"{y} + 24", "datum.note", fontSize=12,
                                      fillOpacity=DIM, limit={"signal": f"{names} - 8"})})
    for i, (name, value, swatch) in enumerate(heads):
        right = f"width - {(len(heads) - 1 - i) * col}"
        marks.append({"type": "text", "interactive": False, "encode": _text(
            right, "8", json.dumps(name), fontSize=12, align="right", fillOpacity=DIM)})
        if swatch:
            marks.append({"type": "rect", "interactive": False, "encode": {"update": {
                "x": {"signal": f"{right} - {round(len(name) * 5.6) + 13}"}, "y": {"value": 4},
                "width": {"value": 8}, "height": {"value": 8},
                "cornerRadius": {"value": 1}, "fill": {"value": swatch}}}})
        marks.append({"type": "text", "from": {"data": "rows"}, "interactive": False,
                      "encode": _text(right, f"{y} + 10", value, align="right")})

    # The bar: the parts from the left, then the rest.
    bar_y = f"{y} + rowHeight - {8 if note else 11}"
    before = "0"
    segments = []
    for i, (_, swatch, _) in enumerate(parts):
        segments.append((before, f"datum.part{i}", {"value": swatch}))
        before = f"{before} + datum.part{i}"
    segments.append((before, f"(datum.total - ({before}))", {"signal": "datum.color"}))
    for start, size, fill in segments:
        marks.append({"type": "rect", "from": {"data": "rows"}, "interactive": False, "encode": {
            "update": {
                "x": {"signal": f"scale('bar', {start}) + (({start}) > 0 ? 1 : 0)"},
                "x2": {"signal": f"scale('bar', {start} + {size})"},
                "y": {"signal": bar_y}, "height": {"value": 5},
                "cornerRadius": {"value": 1.5}, "fill": fill,
                "fillOpacity": {"signal": f"{size} > 0 ? 1 : 0"}}}})
    marks.append(_empty_note("rows"))

    transform = source + [{"type": "formula", "as": k, "expr": v} for k, v in fields.items()]
    transform.append({"type": "filter", "expr": "datum.total > 0"})
    if ranked:
        transform.append({"type": "collect", "sort": {"field": "total", "order": "descending"}})
    transform += [{"type": "window", "ops": ["row_number"], "as": ["i"]},
                  {"type": "filter", "expr": f"datum.i <= {rows}"}]
    most, x_scale = _most("rows", "total")
    return _spec(
        index, aggs, **query, signals=signals,
        data=[{"name": "rows", "source": "raw", "transform": transform}, most],
        scales=[{"name": "bar", "type": "linear", "range": "width", "domain": x_scale}],
        marks=marks)


def _week_heatmap(index, value, aggs, what, **query):
    """What happens at which hour of which weekday, in the reader's time zone."""
    shade = "0.15 + 0.85 * datum.n / most"
    return _spec(
        index, {"time": {"date_histogram": {"field": "@timestamp", "interval": "1h",
                                            "min_doc_count": 1}, "aggs": aggs}}, **query,
        signals=[{"name": "most", "update": "max(1, data('peak')[0] ? data('peak')[0].n : 1)"},
                 {"name": "cellW", "update": "(width - 36) / 24"},
                 {"name": "cellH", "update": "(height - 40) / 7"}],
        data=[
            {"name": "hours", "source": "raw", "transform": [
                {"type": "flatten", "fields": ["time.buckets"], "as": ["b"]},
                {"type": "formula", "as": "cell",
                 "expr": "(day(datum.b.key) + 6) % 7 * 24 + hours(datum.b.key)"},
                {"type": "formula", "as": "v", "expr": value},
                {"type": "aggregate", "groupby": ["cell"], "ops": ["sum"], "fields": ["v"],
                 "as": ["n"]}]},
            {"name": "peak", "source": "hours", "transform": [
                {"type": "aggregate", "ops": ["max"], "fields": ["n"], "as": ["n"]}]},
            {"name": "cells", "transform": [
                {"type": "sequence", "start": 0, "stop": 168, "as": "cell"},
                {"type": "formula", "as": "d", "expr": "floor(datum.cell / 24)"},
                {"type": "formula", "as": "h", "expr": "datum.cell % 24"},
                {"type": "formula", "as": "day", "expr": "dayAbbrevFormat((datum.d + 1) % 7)"},
                {"type": "lookup", "from": "hours", "key": "cell", "fields": ["cell"],
                 "values": ["n"], "default": 0}]},
            {"name": "key", "transform": [
                {"type": "sequence", "start": 0, "stop": 5, "as": "i"}]},
        ],
        marks=[
            {"type": "rect", "from": {"data": "cells"}, "encode": {
                "update": {
                    "x": {"signal": "36 + datum.h * cellW"}, "width": {"signal": "cellW - 2"},
                    "y": {"signal": "datum.d * cellH"}, "height": {"signal": "cellH - 2"},
                    "cornerRadius": {"value": 2},
                    "fill": {"signal": f"datum.n ? '{RED}' : '{GRAY}'"},
                    "fillOpacity": {"signal": f"datum.n ? {shade} : 0.12"},
                    "stroke": {"value": None},
                    "tooltip": {"signal": "{title: datum.day + ' ' + format(datum.h, '02') + "
                                          f"':00', {json.dumps(what)}: format(datum.n, ',')}}"}},
                "hover": {"stroke": {"value": GRAY}, "strokeWidth": {"value": 2}}}},
            {"type": "text", "from": {"data": "cells"}, "interactive": False, "encode": _text(
                "28", "datum.d * cellH + cellH / 2 - 1", "datum.h ? '' : datum.day",
                align="right", fontSize=12, fillOpacity=DIM)},
            {"type": "text", "from": {"data": "cells"}, "interactive": False, "encode": _text(
                "36 + datum.h * cellW + cellW / 2 - 1", "height - 32",
                "datum.d || datum.h % 3 ? '' : format(datum.h, '02')",
                align="center", fontSize=12, fillOpacity=DIM)},
            {"type": "text", "interactive": False, "encode": _text(
                "36", "height - 8", json.dumps(f"{what} by weekday and hour, in your time zone"),
                fontSize=12, fillOpacity=DIM)},
            {"type": "text", "interactive": False, "encode": _text(
                "width - 122", "height - 8", "'1'", align="right", fontSize=12,
                fillOpacity=DIM)},
            {"type": "rect", "from": {"data": "key"}, "interactive": False, "encode": {"update": {
                "x": {"signal": "width - 116 + datum.i * 15"}, "width": {"value": 13},
                "y": {"signal": "height - 14"}, "height": {"value": 11},
                "cornerRadius": {"value": 2}, "fill": {"value": RED},
                "fillOpacity": {"signal": "0.15 + 0.85 * datum.i / 4"}}}},
            {"type": "text", "interactive": False, "encode": _text(
                "width - 36", "height - 8", _number("most"), fontSize=12, fillOpacity=DIM)},
        ])


# ---------------------------------------------------------------------------
# WAF dashboard
# ---------------------------------------------------------------------------

_WAF_QUERY = {"filters": WAF_FILTER, "exclude": WAF_EXCLUDE}
# The columns "Blocked" and "Detected" add up to the requests.
_WAF_ROWS = {**_WAF_QUERY, "show_total": False}


def _blocked_and_detected(at):
    """Parts of a ranking row or a time bucket with the aggs of _flagged()."""
    # Both numbers are estimates, so do not let the difference go below 0.
    return [("Blocked", RED, f"{at}.blocked.n.value"),
            ("Detected", AMBER, f"max(0, {at}.n.value - {at}.blocked.n.value)")]


def waf_summary():
    """Headline numbers, compared with as long a time before."""
    counts = {
        **_flagged(20000),
        "clients": _unique("client_ip"),
        "hosts": _unique("host"),
        "rules": {"nested": {"path": "detail.rules"}, "aggs": {
            "real": {"filter": IS_RULE, "aggs": {"n": _unique(RULE_ID)}}}},
    }
    bounds = {"from": {"%timefilter%": "min"}, "to": {"%timefilter%": "max"}}
    # The time picker cannot be shifted by its own length in a range query. The
    # script only sees the events of the 31 days before the time range.
    before = {"bool": {"filter": [
        {"range": {"@timestamp": {"gte": {"%timefilter%": "min", "shift": -31, "unit": "d"},
                                  "lt": {"%timefilter%": "min"}}}},
        {"script": {"script": {
            "lang": "painless", "params": bounds,
            "source": "doc['@timestamp'].value.toInstant().toEpochMilli() >= "
                      "2 * params.from - params.to"}}}]}}
    now = {"range": {"@timestamp": {"%timefilter%": True}}}

    def tile(label, expr, more_is_bad=True, share=False):
        new, old = f"({expr.format(w='datum.now')})", f"({expr.format(w='datum.before')})"
        diff = f"round(({new} - {old}) * 1000) / 10" if share else \
            f"({old} ? round(({new} - {old}) / {old} * 100) : {new} ? 100 : 0)"
        text = f"format(abs({diff}), ',') + '{' pts' if share else '%'} vs. previous period'"
        if not share:
            text = f"{old} || !{new} ? {text} : 'New since previous period'"
        known = "datum.now.meta.to - datum.now.meta.from <= 31 * 864e5"
        return (label, f"format({new}, '.1~%')" if share else _number(new),
                f"!({known}) ? '' : {diff} == 0 ? 'Same as previous period' : {text}",
                f"!({known}) || {diff} == 0 ? 0 : "
                f"({diff} > 0 ? 1 : -1) * {1 if more_is_bad else 2}")

    return _tiles(WAF, {
        "now": {"filter": now, "meta": bounds, "aggs": counts},
        "before": {"filter": before, "aggs": counts},
    }, [
        tile("Blocked requests", "{w}.blocked.n.value"),
        tile("Detected only", "max(0, {w}.n.value - {w}.blocked.n.value)"),
        tile("Block share", "{w}.n.value ? min(1, {w}.blocked.n.value / {w}.n.value) : 0",
             more_is_bad=False, share=True),
        tile("Source IPs", "{w}.clients.value"),
        tile("Rules triggered", "{w}.rules.real.n.value"),
        tile("Hosts targeted", "{w}.hosts.value"),
    ], **_WAF_QUERY, time_range={"bool": {"should": [now, before], "minimum_should_match": 1}})


def waf_timeline():
    return _stacked_columns(WAF, _flagged(), _blocked_and_detected("datum.b"), **_WAF_QUERY)


def _per_rule(aggs):
    """Aggs on the rules of an event, counting requests like _flagged()."""
    return {"rules": {"nested": {"path": "detail.rules"}, "aggs": aggs}}


_PARENT = {"request": {"reverse_nested": {}, "aggs": _flagged()}}


def waf_categories():
    filters = {key: {"regexp": {RULE_ID: regexp}} for key, _, regexp in CATEGORIES}
    return _ranking(
        WAF, _per_rule({"category": {"filters": {"filters": filters}, "aggs": _PARENT}}),
        "Category", "datum.b.label", "datum.b.a.request.n.value",
        parts=_blocked_and_detected("datum.b.a.request"),
        items=[({"label": label, "regexp": regexp}, f"rules.category.buckets.{key}")
               for key, label, regexp in CATEGORIES],
        click=f"{{regexp: {{'{RULE_ID}': datum.b.regexp}}}}", **_WAF_ROWS)


def waf_rules():
    return _ranking(
        WAF, _per_rule({"real": {"filter": IS_RULE, "aggs": {"ids": {
            "terms": _top_terms(RULE_ID, order={"request>n": "desc"}),
            "aggs": {**_PARENT, "msg": {"terms": {"field": "detail.rules.msg", "size": 1}}}}}}}),
        "Rule", "datum.b.key", "datum.b.request.n.value",
        parts=_blocked_and_detected("datum.b.request"), buckets="rules.real.ids.buckets",
        note="length(datum.b.msg.buckets) ? datum.b.msg.buckets[0].key : ''",
        click=f"{{term: {{'{RULE_ID}': datum.b.key}}}}", click_label="'Rule ' + datum.label",
        mono=True, **_WAF_ROWS)


def _waf_top(field, header, note=None, more=None, label="datum.b.key", mono=True, rows=10):
    return _ranking(
        WAF, {"top": {"terms": _top_terms(field, order={"n": "desc"}),
                      "aggs": {**_flagged(), **(more or {})}}},
        header, label, "datum.b.n.value", parts=_blocked_and_detected("datum.b"),
        buckets="top.buckets", note=note, mono=mono, rows=rows,
        click=f"{{term: {{'{field}': datum.b.key}}}}",
        click_label=f"'{header}: ' + datum.label", **_WAF_ROWS)


def _plural(count, one, many):
    return f"format({count}, ',') + ({count} == 1 ? ' {one}' : ' {many}')"


def waf_paths():
    return _waf_top("uri.path", "Path", more={"clients": _unique("client_ip")},
                    note=_plural("datum.b.clients.value", "source IP", "source IPs"))


def _top_key(name, otherwise="''"):
    return f"(length(datum.b.{name}.buckets) ? datum.b.{name}.buckets[0].key : {otherwise})"


# Where a client IP is: "Minneapolis, United States". Empty if the logs do not
# say. Logs without the name of the country show its code.
_PLACE_AGGS = {name: {"terms": _top_terms(name, 1)}
               for name in ("city", "country", "country_name")}
_CITY, _COUNTRY = _top_key("city"), _top_key("country_name", _top_key("country"))
_PLACE = f"{_CITY} + ({_CITY} && {_COUNTRY} ? ', ' : '') + {_COUNTRY}"


def waf_clients():
    return _waf_top("client_ip", "Source IP", more={"paths": _unique("uri.path"), **_PLACE_AGGS},
                    note=f"{_PLACE} + ({_COUNTRY} ? ' · ' : '') + "
                         + _plural("datum.b.paths.value", "path", "paths"))


# The rows are country codes, which the filters use, and show the names.
_COUNTRY_ROWS = {"label": _top_key("country_name", "datum.b.key"),
                 "more": {"clients": _unique("client_ip"), "city": _PLACE_AGGS["city"],
                          "country_name": _PLACE_AGGS["country_name"]}}


def waf_countries():
    return _waf_top("country", "Country", mono=False, rows=8, **_COUNTRY_ROWS,
                    note=_plural("datum.b.clients.value", "source IP", "source IPs")
                         + f" + ({_CITY} ? ', most requests from ' + {_CITY} : '')")


def waf_hosts():
    return _waf_top("host", "Host", rows=8)


def waf_modules():
    return _waf_top("module", "Protection", mono=False, rows=8,
                    label=_name("datum.b.key", MODULES))


def waf_severity():
    # A severity is a name or its syslog number.
    filters = {key: {"terms": {"detail.rules.severity": [key, key.lower(), label, number]}}
               for key, label, number, _ in SEVERITIES}
    return _ranking(
        WAF, _per_rule({"real": {"filter": IS_RULE, "aggs": {
            "severity": {"filters": {"filters": filters}, "aggs": _PARENT}}}}),
        "Severity", "datum.b.label", "datum.b.a.request.n.value", color="datum.b.color",
        items=[({"label": label, "color": color, "names": [key, key.lower(), label, number]},
                f"rules.real.severity.buckets.{key}") for key, label, number, color in SEVERITIES],
        click="{terms: {'detail.rules.severity': datum.b.names}}",
        click_label="'Severity: ' + datum.label", ranked=False, rows=8, **_WAF_QUERY)


def waf_heatmap():
    return _week_heatmap(WAF, "datum.b.n.value", {"n": _unique("unique_id")},
                         "Flagged requests", **_WAF_QUERY)


# ---------------------------------------------------------------------------
# Request dashboard
# ---------------------------------------------------------------------------

# TCP sessions are in the same index and have a status too, but no request.
_HTTP_QUERY = {"filters": [{"exists": {"field": "status"}}],
               "exclude": [{"exists": {"field": "session_time"}}]}
_HTTP_PARTS = [("5xx", RED, "datum.b.server.doc_count"),
               ("4xx", AMBER, "datum.b.client.doc_count")]


def request_summary():
    all_ = "datum.window.doc_count"
    client, server = "datum.window.client.doc_count", "datum.window.server.doc_count"
    p95, p50 = (f"datum.window.p.values['{p}.0'] * 1000" for p in (95, 50))
    sent = "datum.window.bytes.value"
    seconds = "((datum.window.meta.to - datum.window.meta.from) / 1000)"
    return _tiles(REQUESTS, _window({
        **HTTP_SPLIT, "p": _percentiles("request_time", (50, 95)),
        "clients": _unique("client_ip", 20000), "hosts": _unique("host"),
        "bytes": {"sum": {"field": "bytes"}},
    }), [
        ("Requests", _number(all_), f"format({all_} / {seconds}, ',.2~r') + ' per second'", "0"),
        ("Server errors (5xx)", _share(server, all_, 2), _plural(server, "request", "requests"),
         "0"),
        ("Client errors (4xx)", _share(client, all_, 2), _plural(client, "request", "requests"),
         "0"),
        ("Response time (p95)",
         f"isValid(datum.window.p.values['95.0']) ? {_duration(p95)} : '–'",
         f"isValid(datum.window.p.values['50.0']) ? 'Median ' + {_duration(p50)} : ''", "0"),
        ("Client IPs", _number("datum.window.clients.value"),
         _plural("datum.window.hosts.value", "host visited", "hosts visited"), "0"),
        ("Data sent", _bytes(sent),
         f"{all_} ? {_bytes(f'{sent} / {all_}')} + ' per request' : ''", "0"),
    ], **_HTTP_QUERY)


def request_timeline():
    ok = " - ".join(["datum.b.doc_count"] + [f"datum.b.{k}.doc_count" for k in HTTP_SPLIT])
    return _stacked_columns(REQUESTS, HTTP_SPLIT, [
        ("OK (1xx, 2xx)", BLUE, ok),
        ("Redirect (3xx)", AQUA, "datum.b.redirect.doc_count"),
        ("Client error (4xx)", AMBER, "datum.b.client.doc_count"),
        ("Server error (5xx)", RED, "datum.b.server.doc_count"),
    ], **_HTTP_QUERY)


def request_latency():
    return _latency_lines(REQUESTS, "request_time", 1000, **_HTTP_QUERY)


def request_statuses():
    names = {200: "OK", 201: "Created", 204: "No Content", 206: "Partial Content",
             301: "Moved Permanently", 302: "Found", 304: "Not Modified",
             307: "Temporary Redirect", 308: "Permanent Redirect", 400: "Bad Request",
             401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
             408: "Request Timeout", 413: "Content Too Large", 429: "Too Many Requests",
             499: "Client Closed Request", 500: "Internal Server Error", 502: "Bad Gateway",
             503: "Service Unavailable", 504: "Gateway Timeout"}
    return _ranking(
        REQUESTS, {"all": {"filter": {"match_all": {}}, "aggs": {
            "top": {"terms": _top_terms("status")}}}},
        "Status", _name("datum.b.key", {k: f"{k} {v}" for k, v in names.items()}),
        "datum.b.doc_count", buckets="all.top.buckets",
        columns=[("Share", _share("datum.b.doc_count", "datum.all.doc_count"))],
        color=f"datum.b.key >= 500 ? '{RED}' : datum.b.key >= 400 ? '{AMBER}' : "
              f"datum.b.key >= 300 ? '{AQUA}' : '{BLUE}'",
        click="{term: {status: datum.b.key}}", click_label="'Status ' + datum.b.key",
        **_HTTP_QUERY)


def _request_top(field, header, columns=(), more=None, label="datum.b.key", **params):
    return _ranking(
        REQUESTS, {"top": {"terms": _top_terms(field), "aggs": {**HTTP_SPLIT, **(more or {})}}},
        header, label, "datum.b.doc_count", parts=_HTTP_PARTS, columns=columns,
        buckets="top.buckets", click=f"{{term: {{'{field}': datum.b.key}}}}",
        click_label=f"'{header}: ' + datum.label", **{"mono": True, **params}, **_HTTP_QUERY)


def request_hosts():
    return _request_top("host", "Host")


def request_clients():
    return _request_top("client_ip", "Client IP", more=_PLACE_AGGS, note=_PLACE)


def request_countries():
    return _request_top("country", "Country", mono=False, rows=8, **_COUNTRY_ROWS,
                        note=_plural("datum.b.clients.value", "client IP", "client IPs")
                             + f" + ({_CITY} ? ', most requests from ' + {_CITY} : '')")


def request_networks():
    """Who runs the networks that clients are in, such as their provider."""
    more = "datum.b.asns.value > 1 ? ' and ' + (datum.b.asns.value - 1) + ' more' : ''"
    return _request_top(
        "asn_org", "Organization", mono=False,
        more={"asn": {"terms": _top_terms("asn", 1)}, "asns": _unique("asn"),
              "clients": _unique("client_ip")},
        note=f"{_top_key('asn')} + ({more}) + ' · ' + "
             + _plural("datum.b.clients.value", "client IP", "client IPs"))


def request_paths():
    p95 = "datum.b.p.values['95.0']"
    return _request_top(
        "uri.path", "Path", more={"p": _percentiles("request_time"),
                                  "clients": _unique("client_ip"),
                                  "bytes": {"avg": {"field": "bytes"}}},
        columns=[("p95", f"isValid({p95}) ? {_duration(f'{p95} * 1000')} : '–'"),
                 ("Avg. size", "isValid(datum.b.bytes.value) ? "
                               f"{_bytes('datum.b.bytes.value')} : '–'"),
                 ("Client IPs", _number("datum.b.clients.value"))])


# ---------------------------------------------------------------------------
# MCP Gateway dashboard
# ---------------------------------------------------------------------------

_MCP_PARTS = [("Refused", RED, "datum.b.refused.doc_count"),
              ("Failed", AMBER, "datum.b.failed.doc_count")]


def mcp_summary():
    all_ = "datum.window.doc_count"
    refused, failed = "datum.window.refused.doc_count", "datum.window.failed.doc_count"
    p95, p50 = (f"datum.window.p.values['{p}.0']" for p in (95, 50))
    return _tiles(MCP, _window({
        **MCP_SPLIT, "p": _percentiles("latency_ms", (50, 95)),
        "identities": _unique("identity_name"), "servers": _unique("server_name"),
        "tools": _unique("tool"), "teams": _unique("team_name"),
    }), [
        ("Requests", _number(all_),
         _plural("datum.window.servers.value", "server", "servers"), "0"),
        ("Refused", _number(refused), f"{_share(refused, all_)} + ' of requests'", "0"),
        ("Failed", _number(failed), f"{_share(failed, all_)} + ' of requests'", "0"),
        ("Latency (p95)", f"isValid({p95}) ? {_duration(p95)} : '–'",
         f"isValid({p50}) ? 'Median ' + {_duration(p50)} : ''", "0"),
        ("Identities", _number("datum.window.identities.value"),
         f"datum.window.teams.value ? {_plural('datum.window.teams.value', 'team', 'teams')} : ''",
         "0"),
        ("Tools used", _number("datum.window.tools.value"), "''", "0"),
    ])


def mcp_timeline():
    ok = "datum.b.doc_count - datum.b.refused.doc_count - datum.b.failed.doc_count"
    return _stacked_columns(MCP, MCP_SPLIT, [
        ("OK", BLUE, ok),
        ("Failed", AMBER, "datum.b.failed.doc_count"),
        ("Refused", RED, "datum.b.refused.doc_count"),
    ])


def mcp_latency():
    return _latency_lines(MCP, "latency_ms", 1)


def _mcp_top(field, header, label="datum.b.key", mono=False, **more):
    return _ranking(
        MCP, {"top": {"terms": _top_terms(field), "aggs": MCP_SPLIT}},
        header, label, "datum.b.doc_count", parts=_MCP_PARTS, buckets="top.buckets", mono=mono,
        click=f"{{term: {{{field}: datum.b.key}}}}", click_label=f"'{header}: ' + datum.label",
        **more)


def mcp_tools():
    return _mcp_top("tool", "Tool", mono=True)


def mcp_servers():
    return _mcp_top("server_name", "Server")


def mcp_identities():
    return _mcp_top("identity_name", "Identity")


def mcp_methods():
    return _mcp_top("method", "Method", mono=True, rows=6)


def mcp_actions():
    names = {"allow": "Allowed", "deny": "Denied by policy", "dlp_blocked": "Blocked by DLP",
             "guardrail_blocked": "Blocked by a guardrail",
             "blocked": "Blocked by DLP or a guardrail", "auth_failed": "Not authenticated",
             "rate_limited": "Rate limited", "ip_rate_limited": "Rate limited by IP",
             "approval_pending": "Waiting for approval", "notification": "Notification",
             "invalid_request": "Invalid request", "error": "Error",
             "gateway_disabled": "Gateway disabled"}
    return _ranking(
        MCP, {"all": {"filter": {"match_all": {}}, "aggs": {
            "top": {"terms": _top_terms("action", 8)}}}},
        "Decision", _name("datum.b.key", names), "datum.b.doc_count",
        buckets="all.top.buckets", rows=8,
        columns=[("Share", _share("datum.b.doc_count", "datum.all.doc_count"))],
        color=f"indexof({json.dumps(MCP_REFUSED)}, datum.b.key) >= 0 ? '{RED}' : "
              f"indexof(['allow', 'notification'], datum.b.key) >= 0 ? '{BLUE}' : '{AMBER}'",
        click="{term: {action: datum.b.key}}", click_label="'Decision: ' + datum.label")


def mcp_slowest_tools():
    p95 = "datum.b.p.values['95.0']"
    return _ranking(
        MCP, {"timed": {"filter": {"exists": {"field": "latency_ms"}}, "aggs": {
            "top": {"terms": _top_terms("tool", 8, order={"p.95": "desc"}),
                    "aggs": {"p": _percentiles("latency_ms", (50, 95))}}}}},
        "Tool", "datum.b.key", p95, buckets="timed.top.buckets", rows=8, mono=True,
        columns=[("Median", _duration("datum.b.p.values['50.0']")), ("p95", _duration(p95))],
        click="{term: {tool: datum.b.key}}", click_label="'Tool: ' + datum.label",
        total_name=None, show_total=False)
