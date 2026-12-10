"""Package notices from the resolved Android dependency graph, including vendored sources."""
import json
from pathlib import Path
import subprocess
import sys

target = sys.argv[1]
root = Path(__file__).resolve().parents[1]


def cargo(*args):
    return subprocess.check_output(["cargo", *args, "--locked"], cwd=root, text=True)


metadata = json.loads(cargo("metadata", "--format-version", "1", "--filter-platform", target))
packages = {p["id"]: p for p in metadata["packages"]}
nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
pending = [p["id"] for p in packages.values() if p["name"] == "pvpn-android"]
seen = set()
while pending:
    package = pending.pop()
    if package in seen:
        continue
    seen.add(package)
    for dep in nodes[package]["deps"]:
        if any(kind["kind"] is None for kind in dep["dep_kinds"]):
            pending.append(dep["pkg"])

notices = []
for package in sorted((packages[key] for key in seen), key=lambda p: (p["name"], p["version"])):
    source = Path(package["manifest_path"]).parent
    notices.extend([f'{package["name"]} {package["version"]} — {package["license"] or "see source"}',
                    package["repository"] or str(package["source"] or ""), ""])
    files = set()
    for pattern in ["LICENSE*", "LICENCE*", "COPYING*", "NOTICE*", "licenses/*"]:
        files.update(p for p in source.glob(pattern) if p.is_file())
    if package["license_file"]:
        files.add(source / package["license_file"])
    for file in sorted(files):
        notices.extend([file.name, file.read_text(errors="replace"), ""])

out = root / "build/generated/assets/licenses"
out.mkdir(parents=True, exist_ok=True)
(out / f"Rust-{target}.txt").write_text("\n".join(notices))
