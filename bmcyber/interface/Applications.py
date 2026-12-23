"""Read reviewed application declarations before rendering either native service."""
import ipaddress
import json
import re

from bmcyber.constants.DApplication import DApplication as A
from bmcyber.constants.DFail2ban import DFail2ban as F
from bmcyber.constants.DGateway import DGateway as G
from bmcyber.constants.DPolicy import DPolicy
from bmcyber.constants.DText import DText
from bmcyber.entity.Applications import Applications, Endpoint, JournalRule, Route
from bmcyber.interface.CommandText import command_text
from bmcyber.interface.Gateway import checked_name


def unique_keys(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise ValueError(f'duplicate field {key}')
        data[key] = value
    return data


def fields(data, required, optional=()):
    if not isinstance(data, dict) or required - data.keys() or data.keys() - required - set(optional):
        raise ValueError(f'expected fields {sorted(required)}, optional {sorted(optional)}')


def token(value, pattern, field):
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError(f'invalid {field}')
    return value


def backend(value):
    endpoint = token(value, r'(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+):[1-9][0-9]{0,4}', A.BACKENDS)
    host, port = endpoint.rsplit(':', 1)
    if int(port) > A.MAX_PORT:
        raise ValueError('invalid backend port')
    if host.startswith('['):
        host = f'[{ipaddress.IPv6Address(host[1:-1])}]'
    elif re.fullmatch(r'[0-9.]+', host):
        host = str(ipaddress.IPv4Address(host))
    elif '.' in host:
        host = checked_name(host)
    else:
        host = token(host.lower(), r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', A.BACKENDS)
    return f'{host}:{port}'


def registration_error(key, **values):
    localizer, locale = command_text()
    return ValueError(localizer.text(key, locale=locale, **values))


def endpoints_for(items, health_check):
    if not isinstance(items, list):
        raise registration_error(DText.ENDPOINT_LIST)
    endpoints = []
    seen = set()
    for index, item in enumerate(items):
        fields(item, {A.METHOD, A.PATH})
        method, path = item[A.METHOD], item[A.PATH]
        if method not in A.PUBLIC_METHODS:
            raise registration_error(DText.ENDPOINT_METHOD, index=index, methods=', '.join(A.PUBLIC_METHODS))
        if (not isinstance(path, str) or not re.fullmatch(A.HTTP_PATH, path)
                or '//' in path or any(part in ('.', '..') for part in path.split('/'))):
            raise registration_error(DText.ENDPOINT_PATH, index=index)
        if path in (G.READY_PATH, health_check):
            raise registration_error(DText.ENDPOINT_RESERVED, path=path)
        endpoint = Endpoint(method, path)
        if endpoint in seen:
            raise registration_error(DText.ENDPOINT_DUPLICATE, method=method, path=path)
        seen.add(endpoint)
        endpoints.append(endpoint)
    return tuple(endpoints)


def legacy_hostname(data):
    fields(data, {A.ENABLED, A.HOSTNAME, A.BACKENDS, A.HEALTH}, (A.HEADER, A.ENDPOINTS))
    if type(data[A.ENABLED]) is not bool or not isinstance(data[A.HOSTNAME], str):
        raise ValueError('expected boolean enabled and DNS hostname')
    if not isinstance(data[A.BACKENDS], list) or not data[A.BACKENDS]:
        raise ValueError('expected at least one backend')
    servers = tuple(backend(item) for item in data[A.BACKENDS])
    if len(set(servers)) != len(servers):
        raise ValueError('duplicate backend')
    path = token(data[A.HEALTH], A.HTTP_PATH, A.HEALTH)
    token(data.get(A.HEADER, A.DEFAULT_HEADER), r'X-(?:[A-Za-z0-9]+-)*Client-IP', A.HEADER)
    endpoints_for(data.get(A.ENDPOINTS, []), path)
    if data[A.ENABLED]:
        raise registration_error(DText.LEGACY_ROUTE)
    return checked_name(data[A.HOSTNAME])


def route_for(app, data):
    fields(data, {A.ENABLED, A.HOSTNAME, A.NODE_PORT}, (A.PUBLIC,))
    port = data[A.NODE_PORT]
    public = data.get(A.PUBLIC, False)
    if (type(port) is not int or not A.NODE_PORT_MIN <= port <= A.NODE_PORT_MAX
            or type(data[A.ENABLED]) is not bool or type(public) is not bool
            or not isinstance(data[A.HOSTNAME], str)):
        raise registration_error(DText.K3S_ROUTE)
    return Route(app, checked_name(data[A.HOSTNAME]), port, public)


def rules_for(app, data):
    fields(data, {A.UNIT, A.RULES, A.VERIFIED})
    unit = token(data[A.UNIT], r'[a-zA-Z0-9][a-zA-Z0-9_.@-]*\.service', A.UNIT)
    if type(data[A.VERIFIED]) is not bool or not isinstance(data[A.RULES], list) or not data[A.RULES]:
        raise ValueError('expected boolean verified and a nonempty list of rules')
    for rule in data[A.RULES]:
        fields(rule, {A.NAME, A.EVENT, A.WINDOW, A.THRESHOLD})
        name = token(rule[A.NAME], A.IDENTIFIER, A.NAME)
        jail = token(f'{F.PREFIX}{app}-{name}', DPolicy.SOURCE_PATTERN, 'jail source')
        event = token(rule[A.EVENT], r'[a-z][a-z0-9_]*', A.EVENT)
        for key in (A.WINDOW, A.THRESHOLD):
            number = rule[key]
            if type(number) is not int or not 1 <= number <= A.MAX_POLICY_VALUE:
                raise ValueError(f'invalid {key}')
        yield JournalRule(jail, unit, event, rule[A.WINDOW], rule[A.THRESHOLD], data[A.VERIFIED])


def load(root):
    directory = root / A.DIRECTORY
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f'expected application directory: {directory}')
    routes, rules = [], []
    hosts, ports, jails, events = set(), set(), set(), set()
    for path in sorted(directory.iterdir()):
        if path.name == 'README.md':
            continue
        try:
            if path.is_symlink() or not path.is_file() or path.suffix != '.json':
                raise ValueError('expected a regular application JSON file')
            data = json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique_keys)
            fields(data, {A.VERSION, A.APPLICATION}, (A.BALANCING, A.PROTECTION))
            if type(data[A.VERSION]) is not int or data[A.VERSION] not in (A.LEGACY, A.CURRENT):
                raise ValueError('unsupported application contract version')
            app = token(data[A.APPLICATION], A.IDENTIFIER, A.APPLICATION)
            if path.stem != app or not ({A.BALANCING, A.PROTECTION} & data.keys()):
                raise ValueError('filename must match application and at least one service is required')
            if A.BALANCING in data:
                balancing = data[A.BALANCING]
                if data[A.VERSION] == A.LEGACY:
                    hostname = legacy_hostname(balancing)
                else:
                    route = route_for(app, balancing)
                    hostname = route.hostname
                    if route.node_port in ports:
                        raise registration_error(DText.SHARED_PORT, port=route.node_port)
                    ports.add(route.node_port)
                    if balancing[A.ENABLED]:
                        routes.append(route)
                if hostname in hosts:
                    raise ValueError(f'duplicate hostname {hostname}')
                hosts.add(hostname)
            if A.PROTECTION in data:
                for rule in rules_for(app, data[A.PROTECTION]):
                    if rule.jail in jails or (rule.unit, rule.event) in events:
                        raise ValueError(f'duplicate jail or journal event for {rule.jail}')
                    jails.add(rule.jail)
                    events.add((rule.unit, rule.event))
                    rules.append(rule)
        except ValueError as error:
            raise ValueError(f'{path}: {error}') from error
    return Applications(tuple(routes), tuple(rules))
