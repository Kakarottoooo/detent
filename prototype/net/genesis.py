"""Local genesis files. Every configuration value is committed by Node."""

from ..chain import Node
from ..codec import DEFAULT_SUITE
from ..consensus import Canary, Output, Params
from .files import read_json


def configuration(params, *, suite=DEFAULT_SUITE, allocations=(), canaries=()):
    return {"params": params, "suite": suite, "allocations": allocations, "canaries": canaries}


def load_genesis(path) -> Node:
    return node_from_configuration(read_json(path))


def node_from_configuration(config) -> Node:
    schema = {"params": Params, "suite": str, "allocations": Output, "canaries": Canary}
    if type(config) is not dict or config.keys() != schema.keys():
        raise ValueError("invalid genesis fields")
    if type(config["params"]) is not Params:
        raise ValueError("genesis params must be Params")
    for name in ("suite", "allocations", "canaries"):
        values = config[name]
        if type(values) is not tuple or any(type(value) is not schema[name] for value in values):
            raise ValueError(f"invalid genesis {name}")
    return Node(**config)
