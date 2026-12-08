"""Require runtime wheels for dependencies outside locked owner sources."""

from pathlib import Path
import re
import tomllib

owner_git = re.compile(r"https://github\.com/hyperme-sh/[a-z0-9-]+\.git\?[^#]+#[0-9a-f]{40}")
lock = tomllib.loads(Path("uv.lock").read_text())
packages = []
for package in lock["package"]:
    source = package["source"]
    if source == {"editable": "."} or owner_git.fullmatch(source.get("git", "")):
        continue
    packages.append(package["name"])
print(" ".join(packages))
