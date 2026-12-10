"""Write a CycloneDX inventory of distributions used by the Windows build."""

from importlib import metadata
import json
from pathlib import Path
import re
import runpy
import sys

ROOT = Path(__file__).resolve().parent.parent


def main(output: Path) -> None:
    version = runpy.run_path(str(ROOT / "src/uclip/__init__.py"))["__version__"]
    pins = ROOT / "packaging/windows-build-lock.txt"
    components = []
    for line in pins.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        name, wanted = line.split("==", 1)
        installed = metadata.version(name)
        if installed != wanted:
            raise SystemExit(f"Build dependency {name} is {installed}; expected {wanted}")
        purl_name = re.sub(r"[-_.]+", "-", name).lower()
        purl = f"pkg:pypi/{purl_name}@{installed}"
        components.append({
            "type": "application" if name == "pyinstaller" else "library",
            "name": name, "version": installed, "purl": purl, "bom-ref": purl,
        })
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application", "name": "Universal Clipboard", "version": version,
                "bom-ref": "universal-clipboard",
            },
            "properties": [
                {"name": "uclip:inventory:scope", "value": "Pinned Windows Python build distributions"},
                {"name": "uclip:python", "value": sys.version.split()[0]},
            ],
        },
        "components": components,
    }
    output.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
