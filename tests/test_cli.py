import io
import re
import unittest
from hsts_header_check.cli import main
from tests.expected import EXPECTED


def run(args, data=None, opener=None):
    out, err = io.StringIO(), io.StringIO()
    if data is not None:
        opener = lambda path: data
    code = main(args, stdout=out, stderr=err, opener=opener)
    return code, out.getvalue(), err.getvalue()


def response(value):
    return ('HTTP/1.1 200 OK\nStrict-Transport-Security: ' + value + '\n\n').encode('ascii')


class Tests(unittest.TestCase):
    def verify(self, key, value, host='a.example', scheme='https', flags=(), expected_key=None):
        args = ['prog', *flags, 'file', '--scheme', scheme, '--host', host]
        code, out, err = run(args, response(value))
        expected = EXPECTED[expected_key or key.replace('_', '-')]
        self.assertEqual(out, expected)
        self.assertEqual(err, '')
        self.assertEqual(code, 0 if 'noted: yes\n' in expected and 'fields: 1\n' in expected or key == 'json_clean' else 1)

    def error(self, args, code, data=b''):
        self.assertEqual(run(args, data), (2, '', 'hsts-header-check: ' + code + '\n'))

    def test_regex_contrast(self):
        for value, reason in [('max-age=31536000; max-age=0', 'duplicate'), ('max-age=abc; x-max-age=999', 'max-age-bad'), ('foo-max-age=5', 'missing-max-age'), ('max-age=31536000x', 'max-age-bad'), ('includeSubDomains; max-age=60; includeSubDomains', 'duplicate')]:
            self.assertIsNotNone(re.search(r'max-age\s*=\s*"?(\d+)"?', value, re.IGNORECASE))
            self.assertIn('field 1 reason: ' + reason + '\n', run(['p', 'f', '--scheme', 'https', '--host', 'a.example'], response(value))[1])

    def test_json_clean(self):
        self.verify('json_clean', 'max-age=31536000; includeSubDomains; preload', flags=['--json'])

    def test_missing_scheme(self): self.error(['p', 'f', 'https', '--host', 'a.example'], 'arguments')
    def test_json_not_first(self): self.error(['p', 'f', '--scheme', 'https', '--host', 'a.example', '--json'], 'json')
    def test_scheme_uppercase(self): self.error(['p', 'f', '--scheme', 'HTTP', '--host', 'a.example'], 'scheme')
    def test_host_leading_zero(self): self.error(['p', 'f', '--scheme', 'https', '--host', '192.168.001.1'], 'host')
    def test_ipv4_long_part(self): self.error(['p', 'f', '--scheme', 'https', '--host', '1.2.3.' + '9' * 5000], 'host')
    def test_json_twice(self): self.error(['p', '--json', '--json', '--scheme', 'https', '--host', 'a.example'], 'json')
    def test_argv_no_program(self): self.error(['f', '--scheme', 'https', '--host', 'a.example'], 'arguments')
    def test_scheme_before_bad_host(self): self.error(['p', 'f', '--scheme', 'HTTP', '--host', '192.168.001.1'], 'scheme')
    def test_nul(self): self.error(['p', 'f', '--scheme', 'https', '--host', 'a.example'], 'unreadable', b'\0')
    def test_oversize(self): self.error(['p', 'f', '--scheme', 'https', '--host', 'a.example'], 'unreadable', b'a' * 65537)
    def test_bare_cr(self): self.error(['p', 'f', '--scheme', 'https', '--host', 'a.example'], 'unreadable', b'HTTP/1.1 200 OK\r\n\rX')
    def test_obs_fold(self): self.error(['p', 'f', '--scheme', 'https', '--host', 'a.example'], 'unreadable', b'HTTP/1.1 200 OK\n X\n\n')
    def test_no_blank_line(self): self.error(['p', 'f', '--scheme', 'https', '--host', 'a.example'], 'unreadable', b'HTTP/1.1 200 OK\nStrict-Transport-Security: max-age=60\n')
    def test_opener_oserror(self):
        def fail(path): raise OSError()
        self.assertEqual(run(['p', 'f', '--scheme', 'https', '--host', 'a.example'], opener=fail), (2, '', 'hsts-header-check: unreadable\n'))
    def test_crlf_in_memory(self):
        self.assertEqual(run(['p', 'f', '--scheme', 'https', '--host', 'a.example'], response('max-age=60').replace(b'\n', b'\r\n')), (0, EXPECTED['crlf-in-memory'], ''))
    def test_body_leading_space(self):
        self.assertEqual(run(['p', 'f', '--scheme', 'https', '--host', 'a.example'], response('max-age=60') + b'  body\n'), (0, EXPECTED['crlf-in-memory'], ''))
    def test_line_2048_crlf(self):
        line = b'Strict-Transport-Security: max-age=60'
        data = b'HTTP/1.1 200 OK\r\n' + line + b' ' * (2048 - len(line)) + b'\r\n\r\n'
        self.assertEqual(run(['p', 'f', '--scheme', 'https', '--host', 'a.example'], data), (0, EXPECTED['crlf-in-memory'], ''))
    def test_semicolon_run(self): self.verify('semicolon_run', 'max-age=60' + ';' * 40, expected_key='crlf-in-memory')
    def test_valueless_max_age(self): self.verify('valueless_max_age', 'max-age', expected_key='trailing-junk')
    def test_valueless_duplicate(self): self.verify('valueless_duplicate', 'max-age; max-age=60', expected_key='duplicate-max-age')
    def test_empty_header_value(self): self.verify('empty_header_value', '', expected_key='missing-max-age')
    def test_host_case(self):
        out = run(['p', 'samples/clean-preload.txt', '--scheme', 'https', '--host', 'A.Example'])
        self.assertEqual(out, (0, EXPECTED['clean-preload'].replace('host: a.example', 'host: A.Example'), ''))
    def test_two_fields_http(self):
        code, out, err = run(['p', 'samples/two-fields.txt', '--scheme', 'http', '--host', 'a.example'])
        self.assertEqual((code, err), (1, ''))
        self.assertIn('field 1 reason: scheme\n', out)
        self.assertIn('field 2 reason: not-processed\n', out)


SAMPLES = ['clean-preload', 'duplicate-max-age', 'quoted-max-age', 'trailing-junk', 'unknown-digits', 'missing-max-age', 'duplicate-include', 'lowercase-name', 'zero-age', 'two-fields', 'absent', 'cap-differ', 'empty-directives', 'include-and-age']
for sample in SAMPLES:
    def test(self, sample=sample):
        code, out, err = run(['p', 'samples/' + sample + '.txt', '--scheme', 'https', '--host', 'a.example'])
        expected = EXPECTED[sample]
        self.assertEqual(out, expected)
        self.assertEqual(err, '')
        self.assertEqual(code, 0 if 'noted: yes\n' in expected and 'fields: 1\n' in expected else 1)
    setattr(Tests, 'test_' + sample.replace('-', '_'), test)

CASES = {
    'scheme_http': ('max-age=60', 'a.example', 'http'),
    'scheme_keeps_bad': ('max-age=abc', 'a.example', 'http'),
    'host_ipv4': ('max-age=60; includeSubDomains', '192.0.2.10', 'https'),
    'host_ipv4_zero': ('max-age=0', '192.0.2.10', 'https'),
    'host_ipv6': ('max-age=60', '[2001:db8::1]', 'https'),
    'http_over_ip': ('max-age=60', '192.0.2.1', 'http'),
    'include_quoted_empty': ('includeSubDomains=""', 'a.example', 'https'),
    'include_equals': ('includeSubDomains=', 'a.example', 'https'),
    'digits_19': ('max-age=' + '9' * 19, 'a.example', 'https'),
    'digits_20': ('max-age=' + '9' * 20, 'a.example', 'https'),
    'dup_preload': ('max-age=1; preload; preload', 'a.example', 'https'),
    'preload_case': ('max-age=31536000; PreLoad', 'a.example', 'https'),
    'ows': ('max-age = 60 ; includeSubDomains', 'a.example', 'https'),
    'quoted_pair': ('max-age="31\\536000"', 'a.example', 'https'),
    'bad_token': ('max-age=60; ???', 'a.example', 'https'),
    'open_quote': ('max-age="60', 'a.example', 'https'),
    'year_boundary': ('max-age=31536000', 'a.example', 'https'),
    'one_past_year': ('max-age=31536001', 'a.example', 'https'),
    'firefox_cap': ('max-age=3153600000', 'a.example', 'https'),
    'firefox_clip': ('max-age=3153600001', 'a.example', 'https'),
    'leading_zero_age': ('max-age=00060', 'a.example', 'https'),
    'two_unknown': ('max-age=1; Foo; Bar', 'a.example', 'https'),
}
for name, (value, host, scheme) in CASES.items():
    def test(self, name=name, value=value, host=host, scheme=scheme):
        self.verify(name, value, host, scheme, expected_key='leading-zero' if name == 'leading_zero_age' else None)
    setattr(Tests, 'test_' + name, test)
