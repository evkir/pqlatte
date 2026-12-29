# Writing a pack

A pack is a Python class in a package of its own. The complete example is
[`examples/custom-pack/`](../../examples/custom-pack/): it tests a server with the TLS
offers of your own clients. Start from a copy.

## 1. Describe it

```python
from collections.abc import Iterator
from typing import ClassVar

from pqlatte.evidence import Finding
from pqlatte.packs import AttackPack, PackInfo, RunContext, Surface
from pqlatte.scope import Activity


class MyPack(AttackPack):
    info: ClassVar[PackInfo] = PackInfo(
        name="my-pack",
        version="0.1.0",
        summary="What it tests, in one line",
        surfaces=frozenset({Surface.TLS}),
    )
    default_profiles: ClassVar[tuple[str, ...]] = ("client-a", "client-b")
    activity: ClassVar[Activity] = Activity.DISCOVERY
    default_port: ClassVar[int | None] = 443

    def run(self, ctx: RunContext) -> Iterator[Finding]: ...
```

| Attribute | Default | Meaning |
|---|---|---|
| `info` | required | name (lower case, digits and `-`), version, summary, surfaces, references |
| `default_profiles` | `("default",)` | what runs without `--peer`: clients, or parameter sets of a library |
| `activity` | `ACTIVE` | `DISCOVERY` if it sends only what a normal client sends |
| `default_port` | `None` | without one, the user has to name a port |
| `opt_in` | `False` | if true, it runs only when named with `-p` |
| `starttls` | `False` | if true, it also gets targets such as `smtp://host`; its engine must heed `NetworkEngine.starttls` |

The surface decides which targets the pack gets: `KEM` takes `harness:<command>`,
`SIGNATURE` takes `sig-harness:<command>`, `TLS_CLIENT` and `SSH_CLIENT` take
`client:<address>:<port>` and listen for whoever connects, `TLS` and `SSH` take network
targets.

## 2. Write `run`

`ctx` has `target`, `peer_profiles` and `timeout_s`. The rules:

- **The class has to work without arguments**, because PQLatte calls it so. Give every
  argument of the constructor a default.
- **Call `ctx.before_connection()` before every connection.** It waits for the rate
  limit of the scope and counts the connection for the audit log. PQLatte cannot do
  this for you.
- **Start network engines with `ctx.engine(factory)`.** It ties them to the addresses
  the scope check has seen. An engine of your own needs `name`, `addresses` and `starttls`
  (`NetworkEngine` in `src/pqlatte/engines/__init__.py`).
- **Raise an exception if the pack cannot do its job**, for example for an unknown
  profile. It becomes the run's error, exit code 2.
- **Yield results as they come.** At least one finding or piece of evidence is needed;
  a pack that yields nothing is an error, and so is one that yields anything but the
  objects below.

What to yield:

| Object | When |
|---|---|
| `Finding` | a verdict for one client; at most one per profile |
| `Evidence` | the result of a check, `PASSED`, `FAILED` or `OBSERVED` |
| `Vulnerability` | a `FAILED` check means the target is broken; put that evidence in it |

For TLS and SSH negotiation, `pqlatte.tls.classify` turns what one client saw into a
finding with the right verdict. See [Evidence and verdicts](evidence-and-verdicts.md)
for what each verdict needs.

Put what a program may want to know into the `data` of the evidence, under keys that stay
the same, and raise the version of your pack when you change them. The `summary` is for
people. See [Report format](../methodology/report-format.md#evidence-data).

If something could not be tested, say so: evidence with outcome `OBSERVED` and "not
checked" in the summary. Never skip it silently.

## 3. Register it

In the `pyproject.toml` of your package:

```toml
[project.entry-points."pqlatte.packs"]
my-pack = "my_module:MyPack"
```

The name on the left must equal `info.name`. Then install it next to PQLatte. If it
does not load, `pqlatte packs list` shows the reason and exits with 1:

```bash
uv pip install -e examples/custom-pack
pqlatte packs list
pqlatte packs show example-own-clients
```

## 4. Test it

Take the engine as a constructor argument, as the example does, and pass a fake one in
tests. Cover at least a target that passes, one that fails, one that does not answer,
and an unknown profile. `tests/test_examples.py` does this for the example. The [lab](../../lab/README.md) has servers with known answers for a test
over a real connection.

## Stability

[The pack API](pack-api.md) lists the names a pack may rely on and what stays the same in 1.x.
The version is still 0.x: these classes can change in any release. State the versions of
PQLatte your pack was tested with.
