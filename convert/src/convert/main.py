#!/usr/bin/env python3
"""Convert Elasticsearch indexes and Kibana dashboards to OpenSearch / OpenSearch Dashboards."""
import argparse
import copy
import fnmatch
import json
import logging
from collections import defaultdict
from pathlib import Path

import requests
import urllib3
import yaml
from keyrings.efile.handler import FallbackPasswordHandler

from convert import convert_logger

ES_PORT = 9200
DASHBOARD_PORT = 443  # dashboards are behind an nginx frontend

# Elasticsearch field types with a direct OpenSearch equivalent
FIELD_TYPE_MAP = {
    'flattened': 'flat_object',
    'point': 'xy_point',
    'shape': 'xy_shape',
}
# Elasticsearch field types with no OpenSearch equivalent
UNSUPPORTED_FIELD_TYPES = {
    'sparse_vector',
    'semantic_text',
    'aggregate_metric_double',
    'histogram',
    'version',
}
# index.* setting keys that are Elasticsearch/X-Pack only
UNSUPPORTED_INDEX_SETTINGS = {
    'lifecycle': 'Index Lifecycle Management (use OpenSearch ISM policies instead)',
    'mode': 'index.mode (time_series/logsdb indexes)',
    'time_series': 'time series index settings',
    'routing_path': 'time series routing path',
    'look_ahead_time': 'time series look ahead time',
    'look_back_time': 'time series look back time',
    'frozen': 'frozen index',
}
# internal settings that must not be sent on index creation
INTERNAL_INDEX_SETTINGS = {
    'creation_date', 'uuid', 'version', 'provided_name', 'history',
    'resize', 'verified_before_close', 'store',
}
# Kibana saved object types OpenSearch Dashboards can import
SUPPORTED_SAVED_OBJECT_TYPES = {
    'dashboard', 'visualization', 'index-pattern', 'search', 'query',
    'url', 'config', 'timelion-sheet',
}
SAVED_OBJECT_EXPORT_TYPES = [
    'dashboard', 'visualization', 'lens', 'map', 'canvas-workpad',
    'index-pattern', 'search', 'query', 'url', 'tag',
]


class Unsupported:
    """Collects source features that cannot be migrated to the destination."""

    def __init__(self):
        self.items = defaultdict(set)

    def add(self, category, detail):
        self.items[category].add(detail)

    def write(self, path, source, destination):
        lines = ['# Unsupported features',
                 '',
                 f"Source: {source['product']} {source['version']}, "
                 f"destination: {destination['product']} {destination['version']}.",
                 '']
        if not self.items:
            lines.append('No unsupported features were found in the source.')
        for category in sorted(self.items):
            lines.append(f'## {category}')
            lines.append('')
            lines.extend(f'- {detail}' for detail in sorted(self.items[category]))
            lines.append('')
        Path(path).write_text('\n'.join(lines) + '\n')
        convert_logger.info('wrote %s', path)


class Cluster:
    """Thin requests wrapper with failover across the configured servers."""

    def __init__(self, servers, port, account, password, verify, ping='/'):
        self.session = requests.Session()
        self.session.auth = (account, password)
        self.session.verify = verify
        self.base = self._first_alive(servers, port, ping)

    def _first_alive(self, servers, port, ping):
        last_error = None
        for server in servers:
            base = f'https://{server}:{port}'
            try:
                r = self.session.get(base + ping, timeout=10)
                if r.status_code < 500:
                    convert_logger.info('using %s', base)
                    return base
            except requests.RequestException as e:
                last_error = e
                convert_logger.warning('%s unreachable: %s', base, e)
        raise SystemExit(f'No server reachable in {servers}: {last_error}')

    def request(self, method, path, **kwargs):
        r = self.session.request(method, self.base + path, **kwargs)
        r.raise_for_status()
        return r

    def get(self, path, **kwargs):
        return self.request('GET', path, **kwargs).json()

    def put(self, path, **kwargs):
        return self.request('PUT', path, **kwargs).json()

    def post(self, path, **kwargs):
        return self.request('POST', path, **kwargs)


def convert_properties(properties, unsupported, index, path=''):
    """Convert field mappings in place. Returns True if a knn_vector field was produced."""
    needs_knn = False
    for name in list(properties):
        spec = properties[name]
        field = f'{path}{name}'
        ftype = spec.get('type')
        if ftype in UNSUPPORTED_FIELD_TYPES:
            unsupported.add('Field types',
                            f'`{ftype}` — index `{index}` field `{field}` (field dropped)')
            del properties[name]
            continue
        if ftype == 'dense_vector':
            spec['type'] = 'knn_vector'
            if 'dims' in spec:
                spec['dimension'] = spec.pop('dims')
            for key in ('similarity', 'index', 'index_options', 'element_type'):
                if spec.pop(key, None) is not None:
                    unsupported.add(
                        'Field types',
                        f'`dense_vector.{key}` — index `{index}` field `{field}` '
                        f'(converted to `knn_vector`; tune the knn method manually)')
            needs_knn = True
        elif ftype in FIELD_TYPE_MAP:
            spec['type'] = FIELD_TYPE_MAP[ftype]
            unsupported.add('Field types',
                            f'`{ftype}` — index `{index}` field `{field}` '
                            f'(converted to `{FIELD_TYPE_MAP[ftype]}`; query syntax differs)')
        for child_key in ('properties', 'fields'):
            if child_key in spec:
                needs_knn |= convert_properties(spec[child_key], unsupported, index,
                                                path=f'{field}.')
    return needs_knn


def convert_index(name, definition, unsupported):
    """Convert one Elasticsearch index definition into an OpenSearch create-index body."""
    settings = copy.deepcopy(definition.get('settings', {}).get('index', {}))
    mappings = copy.deepcopy(definition.get('mappings', {}))
    aliases = definition.get('aliases', {})

    for key in list(settings):
        if key in INTERNAL_INDEX_SETTINGS:
            del settings[key]
        elif key in UNSUPPORTED_INDEX_SETTINGS:
            unsupported.add('Index settings',
                            f'`index.{key}` — index `{name}`: {UNSUPPORTED_INDEX_SETTINGS[key]}')
            del settings[key]
    tiers = settings.get('routing', {}).get('allocation', {}).get('include', {})
    if tiers.pop('_tier_preference', None):
        unsupported.add('Index settings',
                        f'`index.routing.allocation.include._tier_preference` — index `{name}`: '
                        'Elasticsearch data tiers do not exist in OpenSearch')

    if mappings.pop('runtime', None):
        unsupported.add('Mappings',
                        f'`runtime` fields — index `{name}`: OpenSearch has no runtime '
                        'field mappings (fields dropped; consider derived fields or ingest pipelines)')
    if convert_properties(mappings.get('properties', {}), unsupported, name):
        settings['knn'] = True

    body = {'settings': {'index': settings}, 'mappings': mappings}
    if aliases:
        body['aliases'] = aliases
    return body


def copy_documents(source, destination, index, batch_size):
    """Copy all documents of one index via scroll + bulk."""
    response = source.post(f'/{index}/_search', params={'scroll': '5m'},
                           json={'size': batch_size, 'sort': ['_doc']}).json()
    total = response['hits']['total']['value']
    copied = 0
    scroll_id = response.get('_scroll_id')
    try:
        while True:
            hits = response['hits']['hits']
            if not hits:
                break
            bulk_lines = []
            for hit in hits:
                bulk_lines.append(json.dumps({'index': {'_index': index, '_id': hit['_id']}}))
                bulk_lines.append(json.dumps(hit['_source']))
            result = destination.post(
                '/_bulk', data='\n'.join(bulk_lines) + '\n',
                headers={'Content-Type': 'application/x-ndjson'}).json()
            failures = [item['index'].get('error') for item in result.get('items', [])
                        if item['index'].get('error')]
            if failures:
                convert_logger.error('%s: %d bulk failures, first: %s',
                                     index, len(failures), failures[0])
            copied += len(hits) - len(failures)
            convert_logger.info('%s: copied %d/%d documents', index, copied, total)
            response = source.post('/_search/scroll',
                                   json={'scroll': '5m', 'scroll_id': scroll_id}).json()
            scroll_id = response.get('_scroll_id')
    finally:
        if scroll_id:
            source.request('DELETE', '/_search/scroll', json={'scroll_id': scroll_id})
    return copied, total


def convert_indexes(source, destination, unsupported, args):
    index_names = sorted(name for name in source.get('/_all')
                         if not name.startswith('.')
                         and fnmatch.fnmatch(name, args.indices))
    convert_logger.info('converting %d indexes: %s', len(index_names), ', '.join(index_names))
    for name in index_names:
        definition = source.get(f'/{name}')[name]
        body = convert_index(name, definition, unsupported)
        if args.dry_run:
            convert_logger.info('dry run: would create %s', name)
            continue
        exists = destination.session.head(f'{destination.base}/{name}').status_code == 200
        if exists:
            convert_logger.warning('%s already exists on destination, skipping create', name)
        else:
            destination.put(f'/{name}', json=body)
            convert_logger.info('created index %s', name)
        if not args.skip_data:
            copied, total = copy_documents(source, destination, name, args.batch_size)
            print(f'{name}: {copied}/{total} documents copied')
        else:
            print(f'{name}: index created (data copy skipped)')


def report_dashboard_indices(destination):
    """List every saved-objects index on the OpenSearch backend and how many
    dashboard-related objects each holds.

    OpenSearch Dashboards stores saved objects in `.kibana*` indices on the
    backing cluster. When a tenant header misroutes an import, the objects land
    in a `.kibana_<hash>_<tenant>_1` index instead of the `.kibana_1` the UI
    reads. Reading the indices directly shows exactly where they went.
    """
    indices = destination.get('/_cat/indices/.kibana*,.opensearch_dashboards*',
                              params={'format': 'json'})
    if not indices:
        print('dashboard indices: none found on destination backend')
        return
    print('dashboard indices on OpenSearch backend:')
    for entry in sorted(indices, key=lambda e: e['index']):
        name = entry['index']
        agg = destination.get(f'/{name}/_search',
                              params={'format': 'json'},
                              json={'size': 0,
                                    'aggs': {'types': {'terms': {'field': 'type',
                                                                 'size': 100}}}})
        buckets = agg.get('aggregations', {}).get('types', {}).get('buckets', [])
        breakdown = ', '.join(f"{b['key']}={b['doc_count']}" for b in buckets) or '(empty)'
        print(f"  {name}: {entry['docs.count']} docs [{breakdown}]")


def verify_dashboards(osd, kept, errors, headers, unsupported):
    """Read back each imported saved object to confirm it is actually retrievable.

    Catches silent misrouting (e.g. a tenant header sending the write somewhere
    the UI never reads) that a successCount alone would not reveal.
    """
    failed_keys = {(error.get('type'), error.get('id')) for error in errors}
    verified = 0
    missing = []
    for line in kept:
        obj = json.loads(line)
        key = (obj.get('type'), obj.get('id'))
        if key in failed_keys:
            continue
        title = obj.get('attributes', {}).get('title', obj.get('id', '?'))
        response = osd.session.get(
            f"{osd.base}/api/saved_objects/{obj['type']}/{obj['id']}", headers=headers)
        if response.status_code == 200:
            verified += 1
        else:
            missing.append((obj['type'], title))
            unsupported.add(
                'Dashboards',
                f"`{obj['type']}` saved object `{title}`: import reported success but is not "
                f"readable back from the destination (HTTP {response.status_code}) — "
                'check tenant routing')
    return verified, missing


def convert_dashboards(kibana, osd, destination, unsupported, args):
    export = kibana.post('/api/saved_objects/_export',
                         headers={'kbn-xsrf': 'true', 'Content-Type': 'application/json'},
                         json={'type': SAVED_OBJECT_EXPORT_TYPES,
                               'excludeExportDetails': True})
    kept = []
    for line in export.text.splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        title = obj.get('attributes', {}).get('title', obj.get('id', '?'))
        if obj.get('type') not in SUPPORTED_SAVED_OBJECT_TYPES:
            unsupported.add('Dashboards',
                            f"`{obj.get('type')}` saved object `{title}`: not supported by "
                            'OpenSearch Dashboards (recreate manually)')
            continue
        for key in ('migrationVersion', 'coreMigrationVersion', 'typeMigrationVersion',
                    'managed', 'created_at', 'updated_at'):
            obj.pop(key, None)
        kept.append(json.dumps(obj))
    convert_logger.info('exported %d saved objects, importing %d',
                        len(export.text.splitlines()), len(kept))
    if args.dry_run or not kept:
        print(f'dashboards: {len(kept)} saved objects converted'
              + (' (dry run, not imported)' if args.dry_run else ''))
        return
    headers = {'osd-xsrf': 'true'}
    if args.tenant:
        headers['securitytenant'] = args.tenant
    result = osd.post('/api/saved_objects/_import', params={'overwrite': 'true'},
                      headers=headers,
                      files={'file': ('export.ndjson', '\n'.join(kept) + '\n',
                                      'application/x-ndjson')}).json()
    errors = result.get('errors', [])
    for error in errors:
        unsupported.add('Dashboards',
                        f"import of `{error.get('type')}` "
                        f"`{error.get('meta', {}).get('title', error.get('id'))}` failed: "
                        f"{error.get('error', {}).get('type', 'unknown error')}")
    verified, missing = verify_dashboards(osd, kept, errors, headers, unsupported)
    print(f"dashboards: {result.get('successCount', 0)} saved objects imported, "
          f"{len(errors)} import errors, "
          f"{verified} verified readable, {len(missing)} missing after import")
    report_dashboard_indices(destination)


def main():
    logging.basicConfig()
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument('-l', '--loglevel', default='WARN', help="Python logging level")
    parser.add_argument('-c', '--config', default='config.yaml', help='configuration file')
    parser.add_argument('--indices', default='*', help='glob pattern of indexes to convert')
    parser.add_argument('--batch-size', type=int, default=500, help='documents per bulk request')
    parser.add_argument('--skip-data', action='store_true',
                        help='create indexes but do not copy documents')
    parser.add_argument('--skip-dashboards', action='store_true', help='do not convert dashboards')
    parser.add_argument('--tenant', default='',
                        help='OpenSearch Dashboards tenant to import into '
                             '(leave empty when multitenancy is disabled)')
    parser.add_argument('--dry-run', action='store_true',
                        help='convert and report only; write nothing to the destination')
    parser.add_argument('--ca-cert', help='CA certificate bundle for TLS verification')
    parser.add_argument('--insecure', action='store_true', help='disable TLS verification')
    parser.add_argument('--unsupported', default='Unsupported.MD',
                        help='report of source features unsupported by the destination')
    args = parser.parse_args()
    convert_logger.setLevel(getattr(logging, args.loglevel))

    with open(args.config) as f:
        config = yaml.safe_load(f)
    source_cfg = config['source']
    destination_cfg = config['destination']

    verify = False if args.insecure else (args.ca_cert or True)
    if args.insecure:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    unsupported = Unsupported()
    with FallbackPasswordHandler(source_cfg['product'], source_cfg['account']) as source_password:
        with FallbackPasswordHandler(destination_cfg['product'],
                                     destination_cfg['account']) as destination_password:
            source = Cluster(source_cfg['servers'], ES_PORT,
                             source_cfg['account'], source_password, verify)
            destination = Cluster(destination_cfg['servers'], ES_PORT,
                                  destination_cfg['account'], destination_password, verify)
    convert_indexes(source, destination, unsupported, args)
    if not args.skip_dashboards:
        kibana = Cluster(source_cfg['dashboards'], DASHBOARD_PORT,
                         source_cfg['account'], source_password, verify,
                         ping='/api/status')
        osd = Cluster(destination_cfg['dashboards'], DASHBOARD_PORT,
                      destination_cfg['account'], destination_password, verify,
                      ping='/api/status')
        convert_dashboards(kibana, osd, destination, unsupported, args)

    unsupported.write(args.unsupported, source_cfg, destination_cfg)
    print(f'Unsupported feature report written to {args.unsupported}')


if __name__ == "__main__":
    main()
