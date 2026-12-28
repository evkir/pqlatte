"""Write the published JSON schemas again, after a model changed.

    python tools/schemas.py

Look at the difference before you commit it. A change that makes a reader of the old
schema refuse or misread a new file needs a new format version, see
docs/methodology/report-format.md.
"""

import json
from pathlib import Path

from pqlatte import schemas

FOLDER = Path(__file__).parents[1] / "src" / "pqlatte" / "data" / "schema"


def main() -> None:
    FOLDER.mkdir(exist_ok=True)
    for name in schemas.Name:
        path = FOLDER / schemas.file_name(name)
        path.write_text(json.dumps(schemas.build(name), indent=2) + "\n", encoding="utf-8")
        print(path)


if __name__ == "__main__":
    main()
