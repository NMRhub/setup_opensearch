#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Convert a Kibana 8.x saved-objects export (ndjson) to OpenSearch Dashboards 3.x format.

OpenSearch Dashboards (forked from Kibana 7.10) rejects Kibana 8 exports with
"Unsupported object type" because of Lens, maps, tags, alerts etc.  This script:

  * converts Lens visualizations (standalone objects AND panels embedded by-value
    in dashboards) into classic agg-based visualizations (metric, pie, table,
    line/bar/area, heatmap)
  * extracts by-value dashboard panels into standalone visualization objects
  * rewrites dashboards (panelsJSON, references, options) to the OSD schema
  * passes through index-patterns and Vega visualizations, stripping
    Kibana-8-only attributes
  * drops unsupported objects (tag, alert, url, config, config-global, map)
    and reports everything it dropped or approximated

Lens formulas that are plain wrappers (e.g. "count()") are unwrapped; formulas
with arithmetic (e.g. "sum(x)/1024") cannot be expressed in classic
visualizations, so those panels get a doc-count placeholder metric labelled
"UNCONVERTED FORMULA: ..." for manual rebuilding.
"""

import argparse
import json
import sys
import uuid

MIGRATION_VERSIONS = {
    "index-pattern": {"index-pattern": "7.6.0"},
    "visualization": {"visualization": "7.10.0"},
    "dashboard": {"dashboard": "7.9.3"},
}

DROP_TYPES = {"tag", "alert", "url", "config", "config-global", "map"}

INDEX_PATTERN_ATTRS = ("title", "timeFieldName", "intervalName", "fields",
                       "sourceFilters", "fieldFormatMap", "typeMeta")

ID_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "kibana-to-osd-panel-extraction")

warnings = []


def warn(context, message):
    warnings.append(f"{context}: {message}")


# ---------------------------------------------------------------------------
# Lens column -> classic agg conversion
# ---------------------------------------------------------------------------

def resolve_column(col_id, columns, ctx):
    """Return (column, label_override) unwrapping trivial formula wrappers.

    Returns (None, reason) when the column cannot be represented as one agg.
    """
    col = columns.get(col_id)
    if col is None:
        return None, "column not found in datasource layer"
    if col.get("operationType") != "formula":
        return col, None

    formula = (col.get("params") or {}).get("formula", "?")
    referenced = []
    seen = set()
    stack = list(col.get("references") or [])
    while stack:
        rid = stack.pop()
        if rid in seen:
            continue
        seen.add(rid)
        rcol = columns.get(rid)
        if rcol is None:
            continue
        referenced.append(rcol)
        stack.extend(rcol.get("references") or [])

    ops = [c for c in referenced if c.get("operationType") not in ("math", "formula")]
    maths = [c for c in referenced if c.get("operationType") == "math"]
    trivial = len(ops) == 1 and all(
        isinstance((m.get("params") or {}).get("tinymathAst"), str) for m in maths)
    if trivial:
        return ops[0], col.get("label")
    return None, f"formula not convertible: {formula}"


def metric_agg(col, label_override, ctx):
    """Convert a lens metric column to an OSD agg dict (sans id/schema)."""
    op = col.get("operationType")
    p = col.get("params") or {}
    field = col.get("sourceField")
    label = label_override or col.get("label") or ""

    if p.get("filter"):
        warn(ctx, f"ignored per-metric kql filter on '{label}': "
                  f"{p['filter'].get('query', '')!r}")
    if p.get("timeShift") or col.get("timeShift"):
        warn(ctx, f"ignored time shift on metric '{label}'")

    simple = {"average": "avg", "sum": "sum", "min": "min", "max": "max",
              "median": "median", "unique_count": "cardinality",
              "standard_deviation": "std_dev"}

    if op == "count":
        if field not in (None, "___records___"):
            warn(ctx, f"'count of {field}' (value_count) approximated as record count")
        agg = {"type": "count", "params": {}}
    elif op in simple:
        agg = {"type": simple[op], "params": {"field": field}}
    elif op == "percentile":
        agg = {"type": "percentiles",
               "params": {"field": field, "percents": [p.get("percentile", 95)]}}
    elif op == "last_value":
        agg = {"type": "top_hits",
               "params": {"field": field, "aggregate": "concat", "size": 1,
                          "sortField": p.get("sortField", "@timestamp"),
                          "sortOrder": "desc"}}
    else:
        return None
    if label:
        agg["params"]["customLabel"] = label
    return agg


def bucket_agg(col, metric_agg_ids, ctx):
    """Convert a lens bucket column to an OSD agg dict (sans id/schema)."""
    op = col.get("operationType")
    p = col.get("params") or {}
    field = col.get("sourceField")
    label = col.get("label") or ""

    if op == "terms":
        if p.get("secondaryFields"):
            warn(ctx, f"multi-field terms on '{label}': secondary fields "
                      f"{p['secondaryFields']} dropped")
        ob = p.get("orderBy") or {}
        if ob.get("type") == "column" and ob.get("columnId") in metric_agg_ids:
            order_by = metric_agg_ids[ob["columnId"]]
        elif ob.get("type") == "alphabetical":
            order_by = "_key"
        else:
            order_by = next(iter(metric_agg_ids.values()), "_key")
        agg = {"type": "terms",
               "params": {"field": field,
                          "orderBy": order_by,
                          "order": p.get("orderDirection", "desc"),
                          "size": p.get("size", 5),
                          "otherBucket": bool(p.get("otherBucket")),
                          "otherBucketLabel": "Other",
                          "missingBucket": bool(p.get("missingBucket")),
                          "missingBucketLabel": "Missing"}}
    elif op == "date_histogram":
        agg = {"type": "date_histogram",
               "params": {"field": field,
                          "interval": p.get("interval", "auto"),
                          "useNormalizedOpenSearchInterval": True,
                          "useNormalizedEsInterval": True,
                          "scaleMetricValues": False,
                          "drop_partials": bool(p.get("dropPartials")),
                          "min_doc_count": 0 if p.get("includeEmptyRows") else 1,
                          "extended_bounds": {}}}
    elif op == "filters":
        filters = [{"input": f.get("input", {"query": "*", "language": "kuery"}),
                    "label": f.get("label", "")}
                   for f in p.get("filters", [])]
        agg = {"type": "filters", "params": {"filters": filters}}
    elif op == "range":
        agg = {"type": "range",
               "params": {"field": field, "ranges": p.get("ranges", [])}}
    else:
        return None
    if label and op != "filters":
        agg["params"]["customLabel"] = label
    return agg


class AggList:
    def __init__(self):
        self.aggs = []

    def add(self, agg, schema):
        agg_id = str(len(self.aggs) + 1)
        self.aggs.append({"id": agg_id, "enabled": True, "type": agg["type"],
                          "schema": schema, "params": agg["params"]})
        return agg_id


def build_metrics(agg_list, accessor_ids, columns, ctx, placeholder_context=""):
    """Convert metric accessors; returns {lens column id -> agg id}."""
    ids = {}
    failed = []
    for cid in accessor_ids:
        col, extra = resolve_column(cid, columns, ctx)
        if col is None:
            failed.append(extra)
            warn(ctx, extra)
            continue
        label_override = extra
        agg = metric_agg(col, label_override, ctx)
        if agg is None:
            msg = f"unsupported metric operation '{col.get('operationType')}'"
            failed.append(msg)
            warn(ctx, msg)
            continue
        ids[cid] = agg_list.add(agg, "metric")
    if not ids and accessor_ids:
        reason = failed[0] if failed else "no convertible metric"
        agg_id = agg_list.add(
            {"type": "count",
             "params": {"customLabel": f"UNCONVERTED: {reason}"[:256]}},
            "metric")
        ids[accessor_ids[0]] = agg_id
        warn(ctx, f"all metrics unconvertible ({reason}); "
                  f"placeholder doc-count metric inserted{placeholder_context}")
    return ids


def build_bucket(agg_list, col_id, columns, metric_ids, schema, ctx):
    col, extra = resolve_column(col_id, columns, ctx)
    if col is None:
        warn(ctx, f"bucket dropped: {extra}")
        return None
    agg = bucket_agg(col, metric_ids, ctx)
    if agg is None:
        warn(ctx, f"unsupported bucket operation '{col.get('operationType')}' dropped")
        return None
    return agg_list.add(agg, schema)


# ---------------------------------------------------------------------------
# Lens visualization-state -> classic visState builders
# ---------------------------------------------------------------------------

XY_SERIES_MAP = {"bar": ("histogram", "normal"),
                 "bar_stacked": ("histogram", "stacked"),
                 "bar_percentage_stacked": ("histogram", "stacked"),
                 "bar_horizontal": ("horizontal_bar", "normal"),
                 "bar_horizontal_stacked": ("horizontal_bar", "stacked"),
                 "bar_horizontal_percentage_stacked": ("horizontal_bar", "stacked"),
                 "line": ("line", "normal"),
                 "area": ("area", "normal"),
                 "area_stacked": ("area", "stacked"),
                 "area_percentage_stacked": ("area", "stacked")}


def xy_params(vis_type, mode, percentage, legend_visible, legend_position, series):
    horizontal = vis_type == "horizontal_bar"
    return {
        "type": vis_type,
        "grid": {"categoryLines": False},
        "categoryAxes": [{"id": "CategoryAxis-1", "type": "category",
                          "position": "left" if horizontal else "bottom",
                          "show": True, "style": {}, "scale": {"type": "linear"},
                          "labels": {"show": True, "filter": True, "truncate": 100},
                          "title": {}}],
        "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value",
                       "position": "bottom" if horizontal else "left",
                       "show": True, "style": {},
                       "scale": {"type": "linear",
                                 "mode": "percentage" if percentage else "normal"},
                       "labels": {"show": True, "rotate": 0, "filter": False,
                                  "truncate": 100},
                       "title": {"text": ""}}],
        "seriesParams": series,
        "addTooltip": True,
        "addLegend": legend_visible,
        "legendPosition": legend_position,
        "times": [],
        "addTimeMarker": False,
        "labels": {"show": False},
        "thresholdLine": {"show": False, "value": 10, "width": 1,
                          "style": "full", "color": "#E7664C"},
    }


def convert_lens_state(vis_type, vis, layers, ctx):
    """Build (visState-type, params, aggs, layer_id, ui_state) from lens state."""
    ui_state = {}

    def layer_columns(layer_id):
        return (layers.get(layer_id) or {}).get("columns", {})

    if vis_type == "lnsLegacyMetric":
        layer_id = vis.get("layerId")
        columns = layer_columns(layer_id)
        agg_list = AggList()
        build_metrics(agg_list, [vis.get("accessor")], columns, ctx)
        params = {"addTooltip": True, "addLegend": False, "type": "metric",
                  "metric": {"percentageMode": False, "useRanges": False,
                             "colorSchema": "Green to Red",
                             "metricColorMode": "None",
                             "colorsRange": [{"from": 0, "to": 10000}],
                             "labels": {"show": True}, "invertColors": False,
                             "style": {"bgFill": "#000", "bgColor": False,
                                       "labelColor": False, "subText": "",
                                       "fontSize": 60}}}
        return "metric", params, agg_list.aggs, layer_id, ui_state

    if vis_type == "lnsMetric":
        layer_id = vis.get("layerId")
        columns = layer_columns(layer_id)
        agg_list = AggList()
        metric_ids = build_metrics(agg_list, [vis.get("metricAccessor")], columns, ctx)
        for extra_key in ("secondaryMetricAccessor", "maxAccessor"):
            if vis.get(extra_key):
                warn(ctx, f"metric '{extra_key}' has no classic equivalent; dropped")
        if vis.get("breakdownByAccessor"):
            build_bucket(agg_list, vis["breakdownByAccessor"], columns,
                         metric_ids, "group", ctx)
        params = {"addTooltip": True, "addLegend": False, "type": "metric",
                  "metric": {"percentageMode": False, "useRanges": False,
                             "colorSchema": "Green to Red",
                             "metricColorMode": "None",
                             "colorsRange": [{"from": 0, "to": 10000}],
                             "labels": {"show": True}, "invertColors": False,
                             "style": {"bgFill": "#000", "bgColor": False,
                                       "labelColor": False, "subText": "",
                                       "fontSize": 60}}}
        return "metric", params, agg_list.aggs, layer_id, ui_state

    if vis_type == "lnsPie":
        layer = (vis.get("layers") or [{}])[0]
        layer_id = layer.get("layerId")
        columns = layer_columns(layer_id)
        shape = vis.get("shape", "donut")
        if shape not in ("pie", "donut"):
            warn(ctx, f"partition shape '{shape}' rendered as pie")
        metrics = layer.get("metrics") or ([layer["metric"]] if layer.get("metric") else [])
        if len(metrics) > 1:
            warn(ctx, "pie supports a single metric; extra metrics dropped")
        agg_list = AggList()
        metric_ids = build_metrics(agg_list, metrics[:1], columns, ctx)
        groups = (layer.get("primaryGroups") or layer.get("groups") or []) + \
                 (layer.get("secondaryGroups") or [])
        for gid in groups:
            build_bucket(agg_list, gid, columns, metric_ids, "segment", ctx)
        params = {"type": "pie", "addTooltip": True,
                  "addLegend": layer.get("legendDisplay", "default") != "hide",
                  "legendPosition": layer.get("legendPosition", "right"),
                  "isDonut": shape == "donut",
                  "labels": {"show": layer.get("categoryDisplay", "default") != "hide",
                             "values": layer.get("numberDisplay", "percent") != "hidden",
                             "last_level": True, "truncate": 100}}
        return "pie", params, agg_list.aggs, layer_id, ui_state

    if vis_type == "lnsXY":
        data_layers = [l for l in vis.get("layers", [])
                       if l.get("layerType", "data") == "data"]
        other = len(vis.get("layers", [])) - len(data_layers)
        if other:
            warn(ctx, f"{other} annotation/reference-line layer(s) dropped")
        if not data_layers:
            return None
        if len(data_layers) > 1:
            warn(ctx, f"{len(data_layers)} data layers; only the first was converted")
        layer = data_layers[0]
        layer_id = layer.get("layerId")
        columns = layer_columns(layer_id)
        series_type = layer.get("seriesType") or vis.get("preferredSeriesType", "bar_stacked")
        vtype, mode = XY_SERIES_MAP.get(series_type, ("histogram", "stacked"))
        percentage = "percentage" in series_type
        agg_list = AggList()
        metric_ids = build_metrics(agg_list, layer.get("accessors") or [], columns, ctx)
        if layer.get("xAccessor"):
            build_bucket(agg_list, layer["xAccessor"], columns, metric_ids,
                         "segment", ctx)
        if layer.get("splitAccessor"):
            build_bucket(agg_list, layer["splitAccessor"], columns, metric_ids,
                         "group", ctx)
        legend = vis.get("legend") or {}
        series = []
        for agg in agg_list.aggs:
            if agg["schema"] != "metric":
                continue
            series.append({"show": True,
                           "type": "histogram" if vtype == "horizontal_bar" else vtype,
                           "mode": mode,
                           "data": {"label": agg["params"].get("customLabel") or "Value",
                                    "id": agg["id"]},
                           "valueAxis": "ValueAxis-1",
                           "drawLinesBetweenPoints": True, "lineWidth": 2,
                           "interpolate": "linear", "showCircles": True})
        legend_visible = legend.get("isVisible", True)
        if not legend_visible:
            ui_state = {"vis": {"legendOpen": False}}
        params = xy_params(vtype, mode, percentage, legend_visible,
                           legend.get("position", "right"), series)
        return vtype, params, agg_list.aggs, layer_id, ui_state

    if vis_type == "lnsDatatable":
        layer_id = vis.get("layerId")
        columns = layer_columns(layer_id)
        visible = [c["columnId"] for c in vis.get("columns", [])
                   if not c.get("hidden") and c.get("columnId")]
        bucket_ids, metric_ids_in_order = [], []
        for cid in visible:
            col, _ = resolve_column(cid, columns, ctx)
            target = col if col is not None else columns.get(cid, {})
            (bucket_ids if target.get("isBucketed") else metric_ids_in_order).append(cid)
        agg_list = AggList()
        metric_ids = build_metrics(agg_list, metric_ids_in_order, columns, ctx)
        for cid in bucket_ids:
            build_bucket(agg_list, cid, columns, metric_ids, "bucket", ctx)
        params = {"perPage": 10, "showPartialRows": False,
                  "showMetricsAtAllLevels": False, "showTotal": False,
                  "totalFunc": "sum", "percentageCol": ""}
        return "table", params, agg_list.aggs, layer_id, ui_state

    if vis_type == "lnsHeatmap":
        layer_id = vis.get("layerId")
        columns = layer_columns(layer_id)
        agg_list = AggList()
        metric_ids = build_metrics(agg_list, [vis.get("valueAccessor")], columns, ctx)
        if vis.get("xAccessor"):
            build_bucket(agg_list, vis["xAccessor"], columns, metric_ids,
                         "segment", ctx)
        if vis.get("yAccessor"):
            build_bucket(agg_list, vis["yAccessor"], columns, metric_ids,
                         "group", ctx)
        legend = vis.get("legend") or {}
        params = {"type": "heatmap", "addTooltip": True,
                  "addLegend": legend.get("isVisible", True),
                  "enableHover": False,
                  "legendPosition": legend.get("position", "right"),
                  "times": [], "colorsNumber": 4, "colorSchema": "Greens",
                  "setColorRange": False, "colorsRange": [], "invertColors": False,
                  "percentageMode": False,
                  "valueAxes": [{"show": False, "id": "ValueAxis-1", "type": "value",
                                 "scale": {"type": "linear", "defaultYExtents": False},
                                 "labels": {"show": False, "rotate": 0,
                                            "overwriteColor": False,
                                            "color": "black"}}]}
        return "heatmap", params, agg_list.aggs, layer_id, ui_state

    return None


def clean_filters(filters, ctx):
    cleaned = []
    for f in filters or []:
        f = json.loads(json.dumps(f))
        meta = f.get("meta") or {}
        meta.pop("indexRefName", None)
        f["meta"] = meta
        cleaned.append(f)
    return cleaned


def lens_to_visualization(obj_id, attrs, references, ctx,
                          extra_filters=None, extra_query=None,
                          title_fallback=""):
    """Convert lens attributes to an OSD visualization saved object, or None."""
    vis_type = attrs.get("visualizationType")
    state = attrs.get("state") or {}
    ds = state.get("datasourceStates") or {}
    layers = ((ds.get("formBased") or ds.get("indexpattern") or {}).get("layers")) or {}
    vis = state.get("visualization") or {}

    result = convert_lens_state(vis_type, vis, layers, ctx)
    if result is None:
        warn(ctx, f"lens type '{vis_type}' could not be converted; dropped")
        return None
    vtype, params, aggs, layer_id, ui_state = result

    index_pattern_id = None
    for ref in references or []:
        name = ref.get("name", "")
        if name.endswith(f"indexpattern-datasource-layer-{layer_id}") \
                and ref.get("type") == "index-pattern":
            index_pattern_id = ref.get("id")
            break
    if index_pattern_id is None:
        for ref in references or []:
            if ref.get("type") == "index-pattern":
                index_pattern_id = ref.get("id")
                break
    if index_pattern_id is None:
        warn(ctx, "no index-pattern reference found; dropped")
        return None

    title = attrs.get("title") or title_fallback or f"Converted {vis_type}"
    filters = clean_filters(state.get("filters"), ctx) + \
        clean_filters(extra_filters, ctx)
    query = state.get("query") or {"query": "", "language": "kuery"}
    if extra_query and extra_query.get("query"):
        query = extra_query

    vis_state = {"title": title, "type": vtype, "aggs": aggs, "params": params}
    search_source = {"query": query, "filter": filters,
                     "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}
    return {
        "id": obj_id,
        "type": "visualization",
        "attributes": {
            "title": title,
            "description": attrs.get("description", ""),
            "visState": json.dumps(vis_state),
            "uiStateJSON": json.dumps(ui_state),
            "version": 1,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(search_source)},
        },
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                        "type": "index-pattern", "id": index_pattern_id}],
        "migrationVersion": MIGRATION_VERSIONS["visualization"],
    }


def saved_vis_to_visualization(obj_id, saved_vis, ctx, title_fallback=""):
    """Convert a by-value classic panel (embeddableConfig.savedVis) to an object."""
    vtype = saved_vis.get("type")
    title = saved_vis.get("title") or title_fallback or f"Converted {vtype}"
    data = saved_vis.get("data") or {}
    vis_state = {"title": title, "type": vtype,
                 "aggs": data.get("aggs") or [],
                 "params": saved_vis.get("params") or {}}
    search_source = data.get("searchSource") or {}
    ss = {"query": search_source.get("query", {"query": "", "language": "kuery"}),
          "filter": clean_filters(search_source.get("filter"), ctx)}
    references = []
    index = search_source.get("index")
    if isinstance(index, str):
        ss["indexRefName"] = "kibanaSavedObjectMeta.searchSourceJSON.index"
        references.append({"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                           "type": "index-pattern", "id": index})
    return {
        "id": obj_id,
        "type": "visualization",
        "attributes": {
            "title": title,
            "description": saved_vis.get("description", ""),
            "visState": json.dumps(vis_state),
            "uiStateJSON": json.dumps(saved_vis.get("uiState") or {}),
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(ss)},
        },
        "references": references,
        "migrationVersion": MIGRATION_VERSIONS["visualization"],
    }


# ---------------------------------------------------------------------------
# Object-level conversions
# ---------------------------------------------------------------------------

def convert_index_pattern(obj):
    attrs = {k: v for k, v in obj["attributes"].items()
             if k in INDEX_PATTERN_ATTRS and v is not None}
    return {"id": obj["id"], "type": "index-pattern", "attributes": attrs,
            "references": [], "migrationVersion": MIGRATION_VERSIONS["index-pattern"]}


def convert_visualization(obj):
    """Pass through a classic visualization (vega etc.), stripping 8.x extras."""
    src = obj["attributes"]
    attrs = {"title": src.get("title", ""),
             "description": src.get("description", ""),
             "visState": src.get("visState", "{}"),
             "uiStateJSON": src.get("uiStateJSON", "{}"),
             "version": 1,
             "kibanaSavedObjectMeta": src.get(
                 "kibanaSavedObjectMeta",
                 {"searchSourceJSON": json.dumps(
                     {"query": {"query": "", "language": "kuery"}, "filter": []})})}
    refs = [r for r in obj.get("references", []) if r.get("type") != "tag"]
    return {"id": obj["id"], "type": "visualization", "attributes": attrs,
            "references": refs,
            "migrationVersion": MIGRATION_VERSIONS["visualization"]}


def convert_dashboard(obj, converted_vis_ids, extracted):
    attrs = obj["attributes"]
    dash_id = obj["id"]
    dash_title = attrs.get("title", dash_id)
    ctx_base = f"dashboard '{dash_title}'"
    refs_by_name = {r.get("name"): r for r in obj.get("references", [])}

    if attrs.get("controlGroupInput"):
        try:
            n = len(json.loads(attrs["controlGroupInput"].get(
                "panelsJSON", "{}")))
        except Exception:
            n = "?"
        warn(ctx_base, f"{n} dashboard control(s) dropped (no OSD equivalent)")

    panels = json.loads(attrs.get("panelsJSON", "[]"))
    new_panels, new_refs = [], []

    for panel in panels:
        grid = panel.get("gridData") or {}
        pi = panel.get("panelIndex") or grid.get("i") or str(len(new_panels))
        ptype = panel.get("type")
        ec = panel.get("embeddableConfig") or {}
        panel_title = panel.get("title") or ec.get("title") or ""
        ctx = f"{ctx_base}, panel '{panel_title or pi[:8]}'"
        target_id = None

        if ptype == "map":
            warn(ctx, "map panel dropped (Kibana Maps has no OSD equivalent)")
            continue

        ref = None
        if panel.get("panelRefName"):
            ref = refs_by_name.get(f"{pi}:{panel['panelRefName']}") or \
                refs_by_name.get(panel["panelRefName"])
        if ref is None and ec.get("savedObjectId"):
            ref = {"type": ptype, "id": ec["savedObjectId"]}

        if ref is not None:
            if ref["id"] in converted_vis_ids:
                target_id = ref["id"]
            else:
                warn(ctx, f"referenced {ref.get('type')} {ref['id']} was not "
                          f"convertible; panel dropped")
                continue
        elif ptype == "lens" and ec.get("attributes"):
            lens_attrs = ec["attributes"]
            lens_refs = list(lens_attrs.get("references") or [])
            prefix = f"{pi}:"
            lens_refs += [dict(r, name=r["name"][len(prefix):])
                          for r in obj.get("references", [])
                          if r.get("name", "").startswith(prefix)]
            new_id = str(uuid.uuid5(ID_NAMESPACE, f"{dash_id}:{pi}"))
            vis_obj = lens_to_visualization(
                new_id, lens_attrs, lens_refs, ctx,
                extra_filters=ec.get("filters"), extra_query=ec.get("query"),
                title_fallback=panel_title or f"{dash_title} — panel {pi[:8]}")
            if vis_obj is None:
                continue
            extracted.append(vis_obj)
            target_id = new_id
        elif ptype == "visualization" and ec.get("savedVis"):
            new_id = str(uuid.uuid5(ID_NAMESPACE, f"{dash_id}:{pi}"))
            vis_obj = saved_vis_to_visualization(
                new_id, ec["savedVis"], ctx,
                title_fallback=panel_title or f"{dash_title} — panel {pi[:8]}")
            extracted.append(vis_obj)
            target_id = new_id
        else:
            warn(ctx, f"panel of type '{ptype}' not convertible; dropped")
            continue

        if ec.get("timeRange"):
            warn(ctx, "per-panel time range dropped (not supported in OSD)")
        if ref is not None and (ec.get("filters") or
                                (ec.get("query") or {}).get("query")):
            warn(ctx, "per-panel filters/query on a by-reference panel dropped")

        ref_name = f"panel_{len(new_panels)}"
        new_panel = {"version": "7.10.0",
                     "gridData": {"x": grid.get("x", 0), "y": grid.get("y", 0),
                                  "w": grid.get("w", 24), "h": grid.get("h", 15),
                                  "i": pi},
                     "panelIndex": pi,
                     "embeddableConfig": {},
                     "panelRefName": ref_name}
        if panel_title:
            new_panel["title"] = panel_title
        if ec.get("hidePanelTitles") is not None:
            new_panel["embeddableConfig"]["hidePanelTitles"] = ec["hidePanelTitles"]
        new_panels.append(new_panel)
        new_refs.append({"name": ref_name, "type": "visualization",
                         "id": target_id})

    try:
        options = json.loads(attrs.get("optionsJSON", "{}"))
    except Exception:
        options = {}
    try:
        ss = json.loads(attrs.get("kibanaSavedObjectMeta", {})
                        .get("searchSourceJSON", "{}"))
    except Exception:
        ss = {}

    new_attrs = {
        "title": dash_title,
        "description": attrs.get("description", ""),
        "panelsJSON": json.dumps(new_panels),
        "optionsJSON": json.dumps({
            "useMargins": options.get("useMargins", True),
            "hidePanelTitles": options.get("hidePanelTitles", False)}),
        "version": 1,
        "timeRestore": attrs.get("timeRestore", False),
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
            "query": ss.get("query", {"query": "", "language": "kuery"}),
            "filter": clean_filters(ss.get("filter"), ctx_base)})},
    }
    for key in ("timeFrom", "timeTo", "refreshInterval"):
        if attrs.get(key) is not None:
            new_attrs[key] = attrs[key]

    return {"id": dash_id, "type": "dashboard", "attributes": new_attrs,
            "references": new_refs,
            "migrationVersion": MIGRATION_VERSIONS["dashboard"]}


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Convert Kibana 8.x saved-objects ndjson to "
                    "OpenSearch Dashboards 3.x format")
    parser.add_argument("input", nargs="?", default="export.ndjson",
                        help="Kibana export file (default: export.ndjson)")
    parser.add_argument("-o", "--output", default=None,
                        help="output file (default: <input>_osd.ndjson)")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="suppress per-object warnings")
    args = parser.parse_args()
    output = args.output or args.input.rsplit(".ndjson", 1)[0] + "_osd.ndjson"

    objects = []
    with open(args.input) as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                objects.append(json.loads(line))
            except json.JSONDecodeError as e:
                warn(f"line {lineno}", f"invalid JSON skipped: {e}")

    dropped = {}
    index_patterns, visualizations, dashboards = [], [], []
    lens_objects, dashboard_objects = [], []

    for obj in objects:
        otype = obj.get("type")
        if otype is None:
            continue  # Kibana export summary line
        if otype in DROP_TYPES:
            dropped[otype] = dropped.get(otype, 0) + 1
        elif otype == "index-pattern":
            index_patterns.append(convert_index_pattern(obj))
        elif otype == "visualization":
            visualizations.append(convert_visualization(obj))
        elif otype == "lens":
            lens_objects.append(obj)
        elif otype == "dashboard":
            dashboard_objects.append(obj)
        else:
            dropped[otype] = dropped.get(otype, 0) + 1
            warn(f"{otype} {obj.get('id')}", "unknown type dropped")

    lens_converted = lens_failed = 0
    for obj in lens_objects:
        attrs = obj["attributes"]
        ctx = f"lens '{attrs.get('title') or obj['id']}'"
        vis = lens_to_visualization(obj["id"], attrs,
                                    obj.get("references"), ctx)
        if vis is None:
            lens_failed += 1
        else:
            visualizations.append(vis)
            lens_converted += 1

    converted_vis_ids = {v["id"] for v in visualizations}
    extracted = []
    for obj in dashboard_objects:
        dashboards.append(convert_dashboard(obj, converted_vis_ids, extracted))
    visualizations.extend(extracted)

    known_ids = {(o["type"], o["id"])
                 for o in index_patterns + visualizations + dashboards}
    missing = set()
    for o in visualizations + dashboards:
        for r in o["references"]:
            if (r["type"], r["id"]) not in known_ids:
                missing.add(f"{r['type']} {r['id']} (referenced by "
                            f"{o['type']} '{o['attributes'].get('title', o['id'])}')")

    with open(output, "w") as f:
        for o in index_patterns + visualizations + dashboards:
            f.write(json.dumps(o) + "\n")

    print(f"Read {len(objects)} lines from {args.input}")
    print(f"Wrote {len(index_patterns) + len(visualizations) + len(dashboards)} "
          f"objects to {output}:")
    print(f"  index-pattern : {len(index_patterns)}")
    print(f"  visualization : {len(visualizations)} "
          f"({lens_converted} from standalone lens, {len(extracted)} extracted "
          f"from dashboard panels)")
    print(f"  dashboard     : {len(dashboards)}")
    if lens_failed:
        print(f"  lens objects that could not be converted: {lens_failed}")
    if dropped:
        print("Dropped unsupported objects: "
              + ", ".join(f"{t}={n}" for t, n in sorted(dropped.items())))
    if missing:
        print(f"\nWARNING: {len(missing)} reference(s) point to objects not in "
              f"the output (import may report missing references):")
        for m in sorted(missing):
            print(f"  - {m}")
    if warnings and not args.quiet:
        print(f"\n{len(warnings)} conversion warning(s):")
        for w in warnings:
            print(f"  - {w}")
    print("\nImport the output via OSD: Dashboards Management > Saved objects "
          "> Import (enable 'Automatically overwrite conflicts' if re-running).")


if __name__ == "__main__":
    main()
