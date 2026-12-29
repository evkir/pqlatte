# Frozen packs

Packs as somebody wrote them for an older version of PQLatte. They have to load and give the
same results with the code of today: [`tests/test_frozen_packs.py`](../../test_frozen_packs.py).

**Do not edit them to make a test pass.** If one fails, packs of other people fail as well.
See [The pack API](../../../docs/architecture/pack-api.md).

| Folder | What it is |
|---|---|
| `v0_1_0/` | the example pack of the release 0.1.0, not changed by a byte |
| `v0_9_0/` | three packs that together use every name of the pack API |
