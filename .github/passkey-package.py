"""Turns the artifact of a build into the files of a release: passkey-package.py <artifact> <out> --number <n> --upstream <tag>"""
import argparse
import datetime
import hashlib
import pathlib
import shutil
import subprocess
import textwrap
import zipfile

NAME = "KeePassXC-passkey-prototype-x64"
NEWS = "- Übernimmt KeePassXC {UPSTREAM}. Am Prototyp selbst hat sich nichts geändert."
TESTED = ("Automatisch gebaut, alle automatischen Tests bestanden. NOCH NICHT live mit Windows und Browser getestet. "
          "Die folgenden Angaben stammen von früheren Vorabversionen.")

parser = argparse.ArgumentParser()
parser.add_argument("artifact", type=pathlib.Path)
parser.add_argument("out", type=pathlib.Path)
parser.add_argument("--number", required=True)
parser.add_argument("--upstream", required=True, help="version of KeePassXC that it is based on")
parser.add_argument("--commit", default="HEAD")
parser.add_argument("--news", type=pathlib.Path, help="Markdown list of changes")
parser.add_argument("--tested", type=pathlib.Path)
args = parser.parse_args()


def only(pattern):
    found = list(args.artifact.rglob(pattern))
    assert len(found) == 1, (pattern, found)
    return found[0]


values = {
    "NEWS": args.news.read_text(encoding="utf-8").strip() if args.news else NEWS,
    "TESTED": args.tested.read_text(encoding="utf-8").strip() if args.tested else TESTED,
    "NUMBER": args.number,
    "UPSTREAM": args.upstream,
    "DATE": datetime.date.today().strftime("%d.%m.%Y"),
    "COMMIT": subprocess.check_output(["git", "rev-parse", "--short=7", args.commit], text=True).strip(),
}


def fill(name, plain):
    text = (pathlib.Path(__file__).parent / "passkey-release" / name).read_text(encoding="utf-8")
    for key, value in values.items():
        if plain:
            value = "\n".join(textwrap.fill(line.replace("**", "").replace("`", ""), 118,
                                            subsequent_indent="  " if line.startswith("- ") else "")
                              for line in value.splitlines())
        assert f"{{{key}}}" in text or plain or key in ("DATE", "COMMIT"), (name, key)
        text = text.replace(f"{{{key}}}", value)
    return text


args.out.mkdir(parents=True, exist_ok=True)
# Notepad of older Windows versions needs both the mark and the line endings
guide = fill("ANLEITUNG.txt", True).replace("\n", "\r\n").encode("utf-8-sig")
(args.out / "ANLEITUNG.txt").write_bytes(guide)
(args.out / "notes.md").write_text(fill("notes.md", False), encoding="utf-8", newline="\n")
shutil.copy(pathlib.Path(__file__).parent / "passkey-release" / "USBip-LICENSE.txt", args.out)
shutil.copy(only("*-Setup.exe"), args.out / f"{NAME}-Setup.exe")

with zipfile.ZipFile(only("*.zip")) as source, \
        zipfile.ZipFile(args.out / f"{NAME}.zip", "w", zipfile.ZIP_DEFLATED) as target:
    roots = {name.split("/")[0] for name in source.namelist()}
    assert len(roots) == 1, roots
    root = roots.pop()
    target.writestr("ANLEITUNG.txt", guide)
    for item in source.infolist():
        if not item.is_dir() and not item.filename.endswith(("opengl32sw.dll", "/.portable")):
            target.writestr(item, source.read(item), zipfile.ZIP_DEFLATED)
    target.writestr(f"{root}/.portable", "")
    target.writestr(f"{root}/config/keepassxc.ini", "[Browser]\nEnabled=true\nUpdateBinaryPath=false\n")
    target.writestr(f"{root}/config/keepassxc_local.ini", "[Browser]\nSystemPasskeyProvider=true\n")

files = [f"{NAME}.zip", f"{NAME}-Setup.exe", "ANLEITUNG.txt", "USBip-LICENSE.txt"]
sums = "".join(f"{hashlib.sha256((args.out / name).read_bytes()).hexdigest()}  {name}\n" for name in files)
(args.out / "SHA256SUMS.txt").write_text(sums, encoding="utf-8", newline="\n")
print(sums)
