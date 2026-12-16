#!/usr/bin/env python3
"""Independent BRC-38/JCS canonicalization oracle (Wave 7 P09/P10).

RFC 8785 (JCS) subset with an explicitly bounded accepted domain:
objects (string keys), arrays, strings, booleans, null, and integers with
abs <= 2^53-1 serialized in plain decimal. Floats are REJECTED (SPEC_GAP:
ECMAScript number serialization is not exercised; BRC-38 amount fields are
integers). Duplicate keys are rejected by the parser hook. Object members
are ordered by UTF-16BE code units of the key (RFC 8785 section 3.2.3),
which differs from code-point order for astral characters.
This is an oracle/fixture generator only -- it is NOT the Bend production
codec (see NOTES.md); parity with any future Bend implementation must be
proven against these bytes.
"""
import json
import unicodedata


class JcsError(ValueError):
    pass


MAX_SAFE = 2**53 - 1


def _escape(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == '\\':
            out.append('\\\\')
        elif o == 0x08:
            out.append('\\b')
        elif o == 0x0C:
            out.append('\\f')
        elif o == '\n':
            out.append('\\n')
        elif o == '\r':
            out.append('\\r')
        elif o == '\t':
            out.append('\\t')
        elif o < 0x20:
            out.append('\\u%04x' % o)
        else:
            out.append(ch)
    out.append('"')
    return ''.join(out)


def _key_order(k: str) -> bytes:
    return k.encode('utf-16-be', 'surrogatepass')


def canon(v) -> str:
    if v is None:
        return 'null'
    if v is True:
        return 'true'
    if v is False:
        return 'false'
    if isinstance(v, bool):
        raise JcsError('bool')
    if isinstance(v, int):
        if abs(v) > MAX_SAFE:
            raise JcsError('integer outside exact domain')
        return str(v)
    if isinstance(v, float):
        raise JcsError('float outside accepted domain (SPEC_GAP)')
    if isinstance(v, str):
        return _escape(v)
    if isinstance(v, list):
        return '[' + ','.join(canon(x) for x in v) + ']'
    if isinstance(v, dict):
        parts = []
        for k in sorted(v.keys(), key=_key_order):
            if not isinstance(k, str):
                raise JcsError('non-string key')
            parts.append(_escape(k) + ':' + canon(v[k]))
        return '{' + ','.join(parts) + '}'
    raise JcsError(f'unsupported type {type(v)}')


def canon_bytes(v) -> bytes:
    return canon(v).encode('utf-8')


def _no_dupes(pairs):
    obj = {}
    for k, val in pairs:
        if k in obj:
            raise JcsError(f'duplicate key {k!r}')
        obj[k] = val
    return obj


def parse(text):
    if isinstance(text, bytes):
        text = text.decode('utf-8')  # strict: malformed Unicode -> error
    return json.loads(text, object_pairs_hook=_no_dupes,
                      parse_float=lambda x: (_ for _ in ()).throw(JcsError('float token')))


def nfc_utf8(password: str) -> bytes:
    """BRC-39 password pre-processing: NFC then UTF-8 (P11)."""
    if not isinstance(password, str):
        raise JcsError('password must be str')
    return unicodedata.normalize('NFC', password).encode('utf-8')


if __name__ == '__main__':
    # Exercise: ordinary + non-ASCII key ordering, dup rejection, NFC identity.
    doc = {"b": 1, "a": 2, "é": 3, "😀": 4, "z": 5}
    print(canon(doc))
    print(canon_bytes(doc).hex())
    try:
        parse('{"a":1,"a":2}')
        print('DUP NOT REJECTED')
    except JcsError as e:
        print('duplicate rejected:', e)
    a = nfc_utf8('café')   # e + combining acute
    b = nfc_utf8('café')
    print('NFC equal:', a == b, a.hex())
    print('whitespace distinct:', nfc_utf8(' a ') != nfc_utf8('a'))
