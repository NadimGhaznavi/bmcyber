"""Read reviewed application declarations before rendering either native service."""
import ipaddress
import json
import re

from bmcyber.constants.DApplication import DApplication as A
from bmcyber.constants.DFail2ban import DFail2ban as F
from bmcyber.constants.DPolicy import DPolicy
from bmcyber.entity.Applications import Applications, JournalRule, Route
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


def route_for(app, data):
    fields(data, {A.ENABLED, A.HOSTNAME, A.BACKENDS, A.HEALTH}, (A.HEADER,))
    if type(data[A.ENABLED]) is not bool or not isinstance(data[A.HOSTNAME], str):
        raise ValueError('expected boolean enabled and DNS hostname')
    if not isinstance(data[A.BACKENDS], list) or not data[A.BACKENDS]:
        raise ValueError('expected at least one backend')
    servers = tuple(backend(item) for item in data[A.BACKENDS])
    if len(set(servers)) != len(servers):
        raise ValueError('duplicate backend')
    path = token(data[A.HEALTH], r'/[A-Za-z0-9_./-]*', A.HEALTH)
    header = token(data.get(A.HEADER, A.DEFAULT_HEADER), r'X-(?:[A-Za-z0-9]+-)*Client-IP', A.HEADER)
    return Route(app, checked_name(data[A.HOSTNAME]), servers, path, header)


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
    hosts, jails, events = set(), set(), set()
    for path in sorted(directory.iterdir()):
        if path.name == 'README.md':
            continue
        try:
            if path.is_symlink() or not path.is_file() or path.suffix != '.json':
                raise ValueError('expected a regular application JSON file')
            data = json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique_keys)
            fields(data, {A.VERSION, A.APPLICATION}, (A.BALANCING, A.PROTECTION))
            if type(data[A.VERSION]) is not int or data[A.VERSION] != A.CURRENT:
                raise ValueError('unsupported application contract version')
            app = token(data[A.APPLICATION], A.IDENTIFIER, A.APPLICATION)
            if path.stem != app or not ({A.BALANCING, A.PROTECTION} & data.keys()):
                raise ValueError('filename must match application and at least one service is required')
            if A.BALANCING in data:
                route = route_for(app, data[A.BALANCING])
                if route.hostname in hosts:
                    raise ValueError(f'duplicate hostname {route.hostname}')
                hosts.add(route.hostname)
                if data[A.BALANCING][A.ENABLED]:
                    routes.append(route)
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
