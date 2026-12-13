#!/usr/bin/env python3
"""Build a self-contained native marketplace for both local assistants."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist"


def run(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def package(root, platform):
    plugin = root / "plugins/popcorn"
    binary = plugin / "server/popcorn"
    binary.parent.mkdir(parents=True)
    run("go", "build", "-trimpath", "-ldflags=-s -w", "-o", binary, "./cmd/popcorn")
    if platform == "darwin":
        # Ad hoc signing is for local use. A release can supply its own identity.
        identity = os.environ.get("POPCORN_SIGN_IDENTITY", "-")
        run("codesign", "--force", "--sign", identity, binary)
        run("codesign", "--verify", binary)
    version = run(binary, "--version").split()[1]
    for skill in ("popcorn", "setup"):
        dst = plugin / "skills" / skill
        dst.mkdir(parents=True)
        shutil.copyfile(ROOT / "skills" / skill / "SKILL.md", dst / "SKILL.md")
    shutil.copyfile(ROOT / "LICENSE", plugin / "LICENSE")
    shutil.copyfile(ROOT / "packaging/INSTALL.md", root / "README.md")
    shutil.copyfile(root / "README.md", plugin / "README.md")
    meta = dict(name="popcorn", version=version,
                description="Discover AWS guardrails, trace affected workloads and prepare reviewed Terraform changes.")
    source = "./plugins/popcorn"
    author = {"name": "Popcorn"}
    listing = {"name": "popcorn-local", "description": meta["description"], "plugins": [dict(meta, source=source, author=author)], "owner": author}
    write(root / ".claude-plugin/marketplace.json", listing)
    write(plugin / ".claude-plugin/plugin.json", dict(meta, author=author, license="Apache-2.0"))
    write(plugin / ".mcp.json", {"mcpServers": {"popcorn": {
        "command": "${CLAUDE_PLUGIN_ROOT}/server/popcorn", "args": ["mcp", "--plugin"]}}})

    write(root / ".agents/plugins/marketplace.json", {
        "name": "popcorn-local", "interface": {"displayName": "Popcorn"},
        "plugins": [{"name": "popcorn", "source": {"source": "local", "path": source},
                     "policy": {"installation": "AVAILABLE", "authentication": "ON_USE"},
                     "category": "Developer Tools"}]})
    interface = dict(displayName="Popcorn", shortDescription=meta["description"], developerName="Popcorn",
                     category="Developer Tools", capabilities=["Read", "Write"],
                     defaultPrompt=["Show me a Popcorn demo without AWS.",
                                    "What can I prevent in my AWS sandbox?",
                                    "Which workloads could this Terraform change affect?"])
    settings = dict(onboardingSkill="./skills/setup/SKILL.md", interface=interface)
    write(plugin / "plugin.json", dict(meta, extensions={"com.openai": settings}))
    write(plugin / ".codex-plugin/plugin.json", dict(meta, **settings, skills="./skills/", mcpServers="./mcp.json"))
    write(plugin / "mcp.json", {"mcpServers": {"popcorn": {
        "type": "stdio", "command": "./server/popcorn", "cwd": ".", "args": ["mcp", "--plugin"]}}})
    shutil.copyfile(ROOT / "packaging/install.sh", root / "install.sh")
    (root / "install.sh").chmod(0o755)
    if platform == "darwin":
        template = (ROOT / "packaging/installer.applescript").read_text()
        for name, command in (("Claude Code", "claude"), ("Codex", "codex")):
            src = template.replace("@CLIENT_NAME@", name).replace("@CLIENT_COMMAND@", command)
            app = root / f"Install in {name}.app"
            run("osacompile", "-o", app, "-e", src)
            run("codesign", "--force", "--sign", identity, app)
            run("codesign", "--verify", "--strict", app)
    files = [p for p in sorted(root.rglob("*")) if p.is_file()]
    (root / "SHA256SUMS").write_text("".join(f"{sha(p)}  {p.relative_to(root)}\n" for p in files))


def main():
    platform, arch = run("go", "env", "GOOS", "GOARCH").splitlines()
    if platform not in ("darwin", "linux"):
        raise SystemExit("Build on macOS or Linux.")
    OUT.mkdir(exist_ok=True)
    target = OUT / f"popcorn-{platform}-{arch}"
    with tempfile.TemporaryDirectory(dir=OUT) as temp:
        staging = Path(temp) / target.name
        package(staging, platform)
        if target.exists():
            manifest = target / "SHA256SUMS"
            if target.is_symlink() or not manifest.is_file():
                raise SystemExit(f"Unexpected output directory: {target}")
            existing = [p for p in sorted(target.rglob("*")) if p.is_file() and p != manifest]
            if manifest.read_text() != "".join(f"{sha(p)}  {p.relative_to(target)}\n" for p in existing):
                raise SystemExit(f"Preserving locally modified package at {target}. Move it before rebuilding.")
            target.rename(Path(temp) / "previous")
        staging.rename(target)
    archive = target.with_suffix(".zip")
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for p in sorted(target.rglob("*")):
            if p.is_file():
                z.write(p, p.relative_to(OUT))
    Path(str(archive)+".sha256").write_text(f"{sha(archive)}  {archive.name}\n")
    print(archive)


if __name__ == "__main__":
    main()
