"""Original Python graph, retained only as a test oracle during native migration."""
from collections import Counter, deque
from threading import Lock


class Window:
    def __init__(self, capacity=4096, byte_limit=16 * 1024 * 1024):
        self.lock = Lock()
        self.events = deque()
        self.capacity, self.byte_limit = capacity, byte_limit
        self.total = self.bytes = 0
        self.status = 'loading'

    def add(self, event, size):
        with self.lock:
            self.total += 1
            self.bytes += size
            self.events.append((event, size))
            while self.bytes > self.byte_limit or len(self.events) > self.capacity:
                self.bytes -= self.events.popleft()[1]

    def set_status(self, status):
        with self.lock:
            self.status = status

    def query(self, name, args):
        # A view is consistent for one request. Eviction cannot leave dangling edges.
        with self.lock:
            events = [e for e, _ in self.events]
            status, total = self.status, self.total
        if name == 'capture_summary':
            return dict(status=status, decoded=total, retained=len(events), evicted=total-len(events),
                        first=events[0]['id'] if events else None, last=events[-1]['id'] if events else None,
                        flows=len({e['flow'] for e in events if e['flow']}),
                        operations=Counter(e['op'] for e in events),
                        protocols=Counter(p for e in events for p in {l['name'] for l in e['layers']}))
        nodes, edges = project(events)
        if name == 'memory_search':
            words = args['query'].casefold().split()
            kind = args.get('kind')
            matches = []
            for node in nodes.values():
                if kind and kind != node['kind']:
                    continue
                text = ' '.join(str(v) for v in node.values()).casefold()
                if all(word in text for word in words):
                    matches.append(summary(node))
            return page(matches, args)
        ref = args['id']
        if ref not in nodes:
            raise ValueError('Unknown node or outside the retained window.')
        if name == 'memory_get':
            return nodes[ref]
        links = []
        for source, relation, target in edges:
            if source == ref or target == ref:
                out = source == ref
                links.append(dict(direction='out' if out else 'in', relation=relation,
                                  peer=summary(nodes[target if out else source])))
        return dict(id=ref, **page(links, args))


def page(items, args):
    start, limit = args.get('offset', 0), args.get('limit', 20)
    end = start + limit
    return dict(total=len(items), items=items[start:end], nextOffset=end if end < len(items) else None)


def summary(node):
    return {k: node[k] for k in ('id', 'kind', 'label', 'count') if k in node}


def project(events):
    nodes, edges = {}, []
    for e in events:
        n = e['id']
        pid = f'packet:{n}'
        packet = dict(e, id=pid, frame=n, kind='packet', label=f"#{n} {e['op']} — {e['title']}")
        offset = 0
        packet['layers'] = []
        for layer in e['layers']:
            packet['layers'].append(dict(layer, offset=offset))
            offset += layer['n']
        nodes[pid] = packet
        # No frame bytes, paths, source commands or synthetic DNS attribution.
        targets = [('flow', e['flow'], 'in_flow'), ('endpoint', e['src'], 'from'),
                   ('endpoint', e['dst'], 'to'), ('operation', e['op'], 'classified_as')]
        for layer in dict.fromkeys(l['name'] for l in e['layers']):
            targets.append(('protocol', layer, 'has_layer'))
        counted = set()
        for kind, value, relation in targets:
            if not value:
                continue
            key = f'{kind}:{value}'
            node = nodes.setdefault(key, dict(id=key, kind=kind, label=str(value), count=0, bytes=0))
            if key not in counted:
                node['count'] += 1
                node['bytes'] += e['size']
                counted.add(key)
            edges.append((pid, relation, key))
        if e['related']:
            other = f"packet:{e['related']}"
            packet['related_retained'] = other in nodes
            if other in nodes:
                relation = 'possible_dns_match' if e['op'] == 'TCP_SYN' else 'related_to'
                edges.append((pid, relation, other))
    return nodes, edges
