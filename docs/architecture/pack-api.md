# The pack API

What a [pack](writing-a-pack.md) of yours may rely on, and what may change under it.

**In force from version 1.0.** Until then any release can change these names; the
[changelog](../../CHANGELOG.md) says so when one does.

## What belongs to it

The entry point group `pqlatte.packs`, whose entry name equals `info.name`, and these names,
imported from these modules:

| Module | Names |
|---|---|
| `pqlatte.packs` | `AttackPack`, `PackInfo`, `Result`, `RunContext`, `Surface` |
| `pqlatte.evidence` | `Evidence`, `EvidenceKind`, `Finding`, `Outcome` |
| `pqlatte.verdict` | `Verdict` |
| `pqlatte.vuln` | `Severity`, `Vulnerability` |
| `pqlatte.scope` | `Activity` |
| `pqlatte.targets` | `client_bind`, `harness_argv`, `parse_target` |
| `pqlatte.engines` | `NetworkEngine` |
| `pqlatte.engines.openssl` | `Handshake`, `OpenSSLEngine`, `TlsEngine` |
| `pqlatte.tls` | `Observation`, `Offer`, `REFUSALS`, `classify`, `offer` |

These parts of them are for PQLatte's own use and not included:

| Name | Parts |
|---|---|
| `AttackPack` | `accepts`, `activity_on` |
| `Observation` | `pq_names` |
| `OpenSSLEngine` | `binary`, `certificates`, `select`, `suites`, `version` |
| `RunContext` | `addresses`, `limiter` |
| `Surface` | `WEB3` |

**Nothing else is included**, although Python lets you import it: not the built-in packs, not
the other engines, not the functions that load and run packs. If you need one of those, pin
the exact version of PQLatte, and tell us in an
[issue](https://github.com/evkir/pqlatte/issues). A name can be added later, but not taken
back.

## What stays the same in 1.x

- No name, argument, field, attribute or value of an enum goes away or changes its meaning.
- Arguments keep their order, their types and their defaults.
- What is new is optional: an argument with a default, one more value, one more name.
- A class of yours never has to bring more than now: `AttackPack` gets no new abstract method,
  `NetworkEngine` and `TlsEngine` no new member.
- PQLatte creates a pack by calling its class without arguments.
- `AttackPack` never gets a name of its own that starts with an underscore. Begin your
  attributes and methods with one, and a later version cannot collide with them.

What is to go gives a `DeprecationWarning` that names the replacement, and works until 2.0.

## What can change in any release

- **Verdicts.** If PQLatte calls something good that is not, that is fixed at once, also where
  a pack relied on it. The rules for evidence can become stricter for the same reason.
- The text of `summary`, of `reason` and of error messages.
- The values in `REFUSALS` and in the enums: there can be more. Have a case for the rest.
- The JSON files. They have [their own rule](../methodology/report-format.md#when-the-version-changes).
- The versions of Python, pydantic and OpenSSL that PQLatte needs.

## State the versions you support

```toml
dependencies = ["pqlatte>=0.8.1,<2"]
```

Take the oldest version you test with on the left. Before 1.0 comes out, `<2` is a hope and
not a promise, so test with each new release.

## How it is checked

- `tests/fixtures/pack_api.json` has the arguments, fields, defaults and values of all these
  names. A test compares it with the code. `tools/pack_api.py` writes it again, and refuses a
  change that would break a pack.
- `tests/fixtures/frozen_packs/` has packs written for older versions, among them the example
  of 0.1.0. They have to load and to give the same results.
- The example pack may use only the names above, and this page has to list the same names as
  the tool.

This does not prove that your pack will work: a change in behaviour that no frozen pack
notices goes unseen here too. If one breaks your pack, it is a bug, please report it.
