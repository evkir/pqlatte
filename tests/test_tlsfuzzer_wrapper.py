"""The lab tlsfuzzer wrapper's argument handling (pure, no tlsfuzzer needed).

The transport and SNI monkeypatches need tlsfuzzer and tlslite, which live only
in the lab image; the lab CI job exercises them through the key-share suite.
Here we cover the part that would silently break option passing: stripping
``--sni`` before the upstream script parses its own getopt.
"""

import importlib.util
from pathlib import Path
from types import ModuleType

WRAPPER = Path(__file__).parents[1] / "lab" / "tlsfuzzer" / "wrapper.py"


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("pqlatte_tlsfuzzer_wrapper", WRAPPER)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_take_sni_removes_the_flag_in_both_forms_and_leaves_the_rest() -> None:
    w = load()
    argv = ["-h", "x", "--sni", "example.com", "-p", "443", "a: b"]
    assert w._take_sni(argv) == "example.com"
    assert argv == ["-h", "x", "-p", "443", "a: b"]

    argv = ["--sni=host.test", "-h", "x", "c: d"]
    assert w._take_sni(argv) == "host.test"
    assert argv == ["-h", "x", "c: d"]


def test_take_sni_is_none_when_absent_and_keeps_argv() -> None:
    w = load()
    argv = ["-h", "x", "-p", "1", "a: b"]
    assert w._take_sni(argv) is None
    assert argv == ["-h", "x", "-p", "1", "a: b"]
