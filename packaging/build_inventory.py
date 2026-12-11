"""Write a CycloneDX inventory of distributions used by the Windows build."""

from importlib import metadata
import hashlib
import json
from pathlib import Path
import re
import runpy
import sys
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parent.parent


def main(output: Path, executable: Path | None = None, source_commit: str = "") -> None:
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
    if executable is not None:
        from PyInstaller.archive.readers import CArchiveReader

        archive = CArchiveReader(str(executable))
        for name in sorted(archive.toc):
            if not name.lower().endswith((".dll", ".pyd")):
                continue
            bom["components"].append({
                "type": "file",
                "name": name,
                "bom-ref": f"pyinstaller:{name}",
                "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(archive.extract(name)).hexdigest()}],
            })
        bom["metadata"]["properties"].extend([
            {"name": "uclip:inventory:scope", "value": "Native files embedded in the one-file executable"},
            {"name": "uclip:source:commit", "value": source_commit or "unknown"},
        ])
        with ZipFile(output.with_name("third-party-notices.zip"), "w", ZIP_DEFLATED) as notices:
            manifest = ["License and notice files shipped in the pinned Python distributions.",
                        "This inventory includes build tools. See the SBOM for shipped native file digests."]
            for component in components:
                if "purl" not in component:
                    continue
                dist = metadata.distribution(component["name"])
                expression = dist.metadata.get("License-Expression") or "See distribution metadata"
                manifest.append(f"{component['name']} {component['version']}: {expression}")
                for file in dist.files or ():
                    base = file.name.lower()
                    if "licenses" in file.parts or base.startswith(("license", "copying", "notice")):
                        source = dist.locate_file(file)
                        if source.is_file():
                            notices.write(source, f"{component['name']}/{file.as_posix()}")
            notices.writestr("README.txt", "\n".join(manifest) + "\n")
    output.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]) if len(sys.argv) > 2 else None, sys.argv[3] if len(sys.argv) > 3 else "")
