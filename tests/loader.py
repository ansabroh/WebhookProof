"""Local deterministic harness. Does not emulate distributed consensus or GenVM."""
import importlib.util
import sys
import types
from pathlib import Path


def load():
    module = types.ModuleType('genlayer')
    module.u256 = int
    module.Address = str
    module.TreeMap = dict
    identity = lambda f: f
    module.gl = types.SimpleNamespace(
        Contract=object, public=types.SimpleNamespace(write=identity, view=identity),
        message=types.SimpleNamespace(sender_address='0x' + '1' * 40, contract_address='0x' + 'a' * 40, chain_id=61999),
        eq_principle=types.SimpleNamespace(strict_eq=lambda f: f(), prompt_comparative=lambda f, **kw: f()),
        nondet=types.SimpleNamespace(web=types.SimpleNamespace(), exec_prompt=None),
    )
    old = sys.modules.get('genlayer')
    sys.modules['genlayer'] = module
    spec = importlib.util.spec_from_file_location('webhook_under_test', Path(__file__).parents[1] / 'contracts/webhook_proof.py')
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    if old is None:
        del sys.modules['genlayer']
    else:
        sys.modules['genlayer'] = old
    return result
