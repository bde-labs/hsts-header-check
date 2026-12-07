import sys
import json
import re

TOKEN = r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
HEADER = re.compile(r"(" + TOKEN + r"): ?([\t\x20-\x7e]*)\Z")
DIRECTIVE = re.compile(r'(' + TOKEN + r')(?:[ \t]*=[ \t]*(' + TOKEN + r'|"(?:[\t\x20-\x21\x23-\x5b\x5d-\x7e]|\\[\x01-\x7e])*"))?')


def _host(host):
    if any(ord(c) < 33 or ord(c) > 126 for c in host):
        return None
    parts = host.split('.')
    if len(parts) == 4 and all(re.fullmatch(r'[0-9]+', p) for p in parts):
        if all(re.fullmatch(r'(?:0|[1-9][0-9]{0,2})', p) and int(p) <= 255 for p in parts):
            return 'ip'
        return None
    if re.fullmatch(r'\[[0-9A-Fa-f:.]{2,45}\]', host) and ':' in host:
        return 'ip'
    if (1 <= len(host) <= 253 and re.search(r'[A-Za-z]', host)
            and all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', p) for p in parts)):
        return 'name'
    return None


def _read(path):
    with open(path, 'rb') as source:
        return source.read(65537)


def _response(data):
    if not isinstance(data, bytes) or len(data) > 65536:
        return None
    if any(c not in (9, 10, 13) and not 32 <= c <= 126 for c in data):
        return None
    if re.search(b'\r(?!\n)', data):
        return None
    lines = data.decode('ascii').split('\n')
    if lines[-1] == '':
        lines.pop()
    lines = [line[:-1] if line.endswith('\r') else line for line in lines]
    if not lines or not re.fullmatch(r'HTTP/[0-9]\.[0-9] [0-9]{3} [\x20-\x7e]{0,80}', lines[0]):
        return None
    if len(lines[0]) > 2048:
        return None
    fields = []
    count = 0
    for line in lines[1:]:
        if not line:
            return fields
        count += 1
        if count > 64 or len(line) > 2048 or line[0] in ' \t':
            return None
        match = HEADER.fullmatch(line)
        if not match:
            return None
        if match.group(1).lower() == 'strict-transport-security':
            fields.append(match.group(2))
            if len(fields) > 8:
                return None
    return None


def _field(index, status, reason):
    return dict(index=index, status=status, reason=reason, max_age=None,
                include_subdomains=None, unknown=None, rfc=None, chromium=None, firefox=None)


def _parse(value):
    directives = []
    pos = 0
    while True:
        while pos < len(value) and value[pos] in ' \t;':
            pos += 1
        if pos == len(value):
            break
        match = DIRECTIVE.match(value, pos)
        if not match:
            return _field(1, 'ignored', 'grammar')
        name, val = match.groups()
        pos = match.end()
        while pos < len(value) and value[pos] in ' \t':
            pos += 1
        if pos < len(value) and value[pos] != ';':
            return _field(1, 'ignored', 'grammar')
        if val is not None and val.startswith('"'):
            val = re.sub(r'\\([\x01-\x7e])', r'\1', val[1:-1])
        directives.append((name.lower(), val))
        if len(directives) > 32:
            return _field(1, 'ignored', 'grammar')
    names = [name for name, _ in directives]
    if len(set(names)) != len(names):
        return _field(1, 'ignored', 'duplicate')
    values = dict(directives)
    if 'includesubdomains' in values and values['includesubdomains'] is not None:
        return _field(1, 'ignored', 'include-value')
    if 'max-age' not in values:
        return _field(1, 'ignored', 'missing-max-age')
    age = values['max-age']
    if age is None or not re.fullmatch(r'[0-9]{1,19}', age):
        return _field(1, 'ignored', 'max-age-bad')
    age = int(age)
    result = _field(1, 'accepted', None)
    result.update(max_age=age, include_subdomains='includesubdomains' in values,
                  unknown=[name for name in names if name not in ('max-age', 'includesubdomains')],
                  rfc=age, chromium=min(age, 31536000), firefox=min(age, 3153600000))
    return result


def _report(scheme, host, host_class, values):
    fields = []
    if values:
        field = _parse(values[0])
        if field['status'] == 'accepted' and scheme == 'http':
            field = _field(1, 'ignored', 'scheme')
        fields.append(field)
        fields.extend(_field(i, 'not-processed', 'not-processed') for i in range(2, len(values) + 1))
    accepted = bool(fields and fields[0]['status'] == 'accepted')
    field = fields[0] if accepted else None
    noted = accepted and host_class == 'name'
    return dict(scheme=scheme, host=host, finding='host-ip' if accepted and host_class == 'ip' else None,
                noted=noted, action=('remove' if field['rfc'] == 0 else 'set') if noted else None,
                profiles_differ=len({field['rfc'], field['chromium'], field['firefox']}) > 1 if accepted else None,
                preload_scope='header-only', preload=dict(max_age=accepted and field['rfc'] >= 31536000,
                include_subdomains=accepted and field['include_subdomains'], token=accepted and 'preload' in field['unknown']), fields=fields)


def _display(value):
    if value is None:
        return '-'
    if isinstance(value, bool):
        return 'yes' if value else 'no'
    if isinstance(value, list):
        return ','.join(value) if value else '-'
    return str(value)


def _text(report):
    lines = []
    for key in ('scheme', 'host', 'finding', 'noted', 'action', 'profiles_differ', 'preload_scope'):
        lines.append(key.replace('_', '-') + ': ' + _display(report[key]))
    for key in ('max_age', 'include_subdomains', 'token'):
        lines.append('preload-' + key.replace('_', '-') + ': ' + _display(report['preload'][key]))
    lines.append('fields: ' + str(len(report['fields'])))
    for field in report['fields']:
        for key in ('status', 'reason', 'max_age', 'include_subdomains', 'unknown', 'rfc', 'chromium', 'firefox'):
            lines.append('field ' + str(field['index']) + ' ' + key.replace('_', '-') + ': ' + _display(field[key]))
    return '\n'.join(lines) + '\n'


def main(argv=None, stdout=None, stderr=None, opener=None):
    argv = sys.argv if argv is None else argv
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    opener = _read if opener is None else opener
    args = argv[1:]
    error = None
    if '--json' in args[1:]:
        error = 'json'
    else:
        json_output = bool(args and args[0] == '--json')
        if json_output:
            args = args[1:]
        if len(args) != 5 or args[1] != '--scheme' or args[3] != '--host':
            error = 'arguments'
        elif args[2] not in ('http', 'https'):
            error = 'scheme'
        else:
            host_class = _host(args[4])
            if host_class is None:
                error = 'host'
            else:
                try:
                    values = _response(opener(args[0]))
                except (OSError, RecursionError):
                    values = None
                if values is None:
                    error = 'unreadable'
    if error:
        stderr.write('hsts-header-check: ' + error + '\n')
        return 2
    report = _report(args[2], args[4], host_class, values)
    stdout.write(json.dumps(report, indent=2, ensure_ascii=True) + '\n' if json_output else _text(report))
    return 0 if report['noted'] and len(values) == 1 else 1
