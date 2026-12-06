"""JSON transport for consensus objects. Consensus hashes still use codec.encode."""

from dataclasses import fields, is_dataclass
from enum import Enum
from functools import cache
import json
import re
from types import MappingProxyType, UnionType
from typing import Any, Union, get_args, get_origin, get_type_hints

from .. import chain, consensus, primitives


MAX_BYTES = 32 * 1024 * 1024
MAX_DEPTH = 64
_HEX = re.compile(r"[0-9a-fA-F]*")


def _registry():
    classes = {}
    for module in (chain, consensus, primitives):
        for name, cls in vars(module).items():
            if name.startswith("_") or not isinstance(cls, type) or cls.__module__ != module.__name__:
                continue
            if issubclass(cls, Enum) or (is_dataclass(cls) and cls.__dataclass_params__.frozen):
                if cls.__name__ in classes and classes[cls.__name__] is not cls:
                    raise RuntimeError(f"ambiguous wire class {cls.__name__}")
                classes[cls.__name__] = cls
    return classes


_CLASSES = _registry()
_LEGACY_FIELDS = {chain.Header: 2, consensus.Params: 5}
# These fields extend records already sent on the wire. Keep their previous JSON shapes.
_EXTENSIONS = {consensus.Output: 1, consensus.Coin: 1, consensus.Tx: 2,
               consensus.Params: 1, consensus.Snapshot: 1}


@cache
def _hints(cls):
    return get_type_hints(cls)


def _matches(value, hint):
    if hint is Any:
        return True
    origin, args = get_origin(hint), get_args(hint)
    if origin in (Union, UnionType):
        return any(_matches(value, arg) for arg in args)
    if type(value) is not (origin or hint):
        return False
    if not args:
        return True
    if origin is tuple and args[-1] is not Ellipsis:
        return len(value) == len(args) and all(_matches(item, arg) for item, arg in zip(value, args))
    if origin in (dict, MappingProxyType):
        return all(_matches(key, args[0]) and _matches(item, args[1]) for key, item in value.items())
    return all(_matches(item, args[0]) for item in value)


def _encode(value, depth):
    if depth > MAX_DEPTH:
        raise ValueError("wire nesting limit exceeded")
    cls = type(value)
    if value is None or cls in (bool, int, str):
        return value
    if cls is bytes:
        return {"$": "bytes", "hex": value.hex()}

    def child(item):
        return _encode(item, depth + 1)

    if cls is list:
        return [child(item) for item in value]
    if cls in (tuple, set, frozenset):
        items = [child(item) for item in value]
        if cls is not tuple:
            items.sort(key=_json)
        return {"$": cls.__name__, "items": items}
    if cls in (dict, MappingProxyType):
        if cls is dict and all(type(key) is str and key != "$" for key in value):
            return {key: child(item) for key, item in value.items()}
        return {"$": "map" if cls is dict else "proxy",
                "items": [[child(key), child(item)] for key, item in value.items()]}
    if _CLASSES.get(cls.__name__) is cls:
        if isinstance(value, Enum):
            return {"$": "enum", "name": cls.__name__, "member": value.name}
        schema = fields(cls)
        added = _EXTENSIONS.get(cls, 0)
        old_schema = schema[:-added] if added else schema
        if all(getattr(value, field.name) == field.default for field in schema[len(old_schema):]):
            schema = old_schema
            legacy = _LEGACY_FIELDS.get(cls, 0)
            if legacy and all(getattr(value, field.name) == field.default for field in schema[-legacy:]):
                schema = schema[:-legacy]
        return {"$": "record", "name": cls.__name__,
                "fields": {field.name: child(getattr(value, field.name)) for field in schema}}
    raise ValueError(f"unsupported wire type {cls.__name__}")


def _exact_keys(value, expected):
    if type(value) is not dict or value.keys() != expected:
        raise ValueError(f"expected fields {', '.join(sorted(expected))}")


def _decode(value, depth):
    if depth > MAX_DEPTH:
        raise ValueError("wire nesting limit exceeded")
    cls = type(value)
    if value is None or cls in (bool, int, str):
        return value

    def child(item):
        return _decode(item, depth + 1)

    if cls is list:
        return [child(item) for item in value]
    if cls is not dict:
        raise ValueError("unsupported JSON value")
    if "$" not in value:
        return {key: child(item) for key, item in value.items()}
    tag = value["$"]
    if tag == "bytes":
        _exact_keys(value, {"$", "hex"})
        raw = value["hex"]
        if type(raw) is not str or len(raw) % 2 or _HEX.fullmatch(raw) is None:
            raise ValueError("invalid wire hex")
        return bytes.fromhex(raw)
    if tag in ("tuple", "set", "frozenset", "map", "proxy"):
        _exact_keys(value, {"$", "items"})
        items = value["items"]
        if type(items) is not list:
            raise ValueError("wire items must be a JSON list")
        if tag == "tuple":
            return tuple(child(item) for item in items)
        if tag in ("set", "frozenset"):
            result = {child(item) for item in items}
            if len(result) != len(items):
                raise ValueError("duplicate wire set element")
            return result if tag == "set" else frozenset(result)
        result = {}
        for pair in items:
            if type(pair) is not list or len(pair) != 2:
                raise ValueError("wire map items must be pairs")
            key = child(pair[0])
            if key in result:
                raise ValueError("duplicate wire map key")
            result[key] = child(pair[1])
        return result if tag == "map" else MappingProxyType(result)
    if tag not in ("enum", "record"):
        raise ValueError("unknown wire type tag")
    _exact_keys(value, {"$", "name", "member" if tag == "enum" else "fields"})
    name = value["name"]
    record = _CLASSES.get(name) if type(name) is str else None
    if record is None or issubclass(record, Enum) != (tag == "enum"):
        raise ValueError("unknown wire class")
    if tag == "enum":
        member = value["member"]
        if type(member) is not str or member not in record.__members__:
            raise ValueError("unknown enum member")
        return record[member]
    raw = value["fields"]
    schema = fields(record)
    added, legacy = _EXTENSIONS.get(record, 0), _LEGACY_FIELDS.get(record, 0)
    for omitted in (added, added + legacy):
        if omitted and type(raw) is dict and raw.keys() == {field.name for field in schema[:-omitted]}:
            schema = schema[:-omitted]
            break
    _exact_keys(raw, {field.name for field in schema})
    hints = _hints(record)
    values = {}
    for field in schema:
        item = child(raw[field.name])
        if not _matches(item, hints[field.name]):
            raise ValueError(f"wrong wire type for {name}.{field.name}")
        values[field.name] = item
    result = record(**{field.name: values[field.name] for field in schema if field.init})
    if any(not field.init and getattr(result, field.name) != values[field.name] for field in schema):
        raise ValueError(f"inconsistent derived field in {name}")
    return result


def _unique_object(pairs):
    result = {}
    for key, item in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = item
    return result


def _no_number(_):
    raise ValueError("wire numbers must be integers")


def _json(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def dumps(obj) -> bytes:
    raw = _json(_encode(obj, 0)).encode("utf-8")
    if len(raw) > MAX_BYTES:
        raise ValueError("wire size limit exceeded")
    return raw


def loads(raw: bytes):
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        raise ValueError("wire input must be bytes within the size limit")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                           parse_float=_no_number, parse_constant=_no_number)
        return _decode(value, 0)
    except (TypeError, RecursionError, UnicodeError) as exc:
        raise ValueError("invalid wire value") from exc
