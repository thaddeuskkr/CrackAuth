"""Build the GitHub Actions matrix from the mod target manifest."""
import json
import os
import re
from pathlib import Path

LOADERS = ("fabric", "forge", "neoforge")


def release_plan(mod_targets):
    if any(loader not in LOADERS for loader in mod_targets):
        raise ValueError("Unknown mod loader in gradle/mod-targets.json")
    targets = [f"{loader}-{version}" for loader, versions in mod_targets.items() for version in versions]
    project_names = ["common", "velocity", *targets]
    if any(not re.fullmatch(r"[a-z][a-z0-9.-]*", name) for name in project_names):
        raise ValueError("Invalid target in gradle/mod-targets.json")
    if len(project_names) != len(set(project_names)):
        raise ValueError("Duplicate target in gradle/mod-targets.json")

    # Check patch versions alongside their minor release, then upload just the minor's jar.
    groups = {}
    for target in targets:
        if not re.fullmatch(r"[a-z]+-\d+\.\d+(?:\.\d+)?", target):
            raise ValueError(f"Invalid Minecraft target: {target}")
        minor = ".".join(target.split(".")[:2])
        if minor not in targets:
            raise ValueError(f"Missing release target for {target}: {minor}")
        groups.setdefault(minor, []).append(f":{target}")

    return {
        "include": [
            {"name": "velocity", "projects": ":common :velocity"},
            *({"name": minor, "projects": " ".join(projects)} for minor, projects in groups.items()),
        ]
    }


if __name__ == "__main__":
    manifest = Path("gradle/mod-targets.json").read_text(encoding="utf-8")
    matrix = release_plan(json.loads(manifest))
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        print(f"matrix={json.dumps(matrix, separators=(',', ':'))}", file=output)
