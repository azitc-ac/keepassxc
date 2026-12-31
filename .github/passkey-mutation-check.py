"""Breaks the code on purpose and checks that the matching test notices. Restores the sources afterwards."""
import pathlib
import subprocess
import sys

MUTATIONS = [
    ("src/browser/BrowserPasskeys.cpp",
     "signData(authenticatorData + clientDataHash, privateKeyPem)};",
     "buildSignature(authenticatorData, clientDataHash, privateKeyPem)};", "testCreateAndSignIn"),
    ("src/browser/PasskeyProviderHandler.cpp",
     "if (!m_backend.saveDatabase(db)) {", "m_backend.saveDatabase(db);\n    if (false) {", "testCreateSavesDatabase"),
    ("src/browser/PasskeyProviderHandler.cpp",
     "return !entry->isRecycled() && entry->group()", "return entry->group()", "testRecycledEntryIsIgnored"),
]
missed = 0
for path, old, new, test in MUTATIONS:
    original = open(path, encoding="utf-8", newline="").read()
    assert original.count(old) == 1, (path, old)
    try:
        open(path, "w", encoding="utf-8", newline="").write(original.replace(old, new))
        subprocess.run(["cmake", "--build", "build", "--config", "Release", "--target", "testpasskeyprovider",
                        "--parallel"], check=True, stdout=subprocess.DEVNULL)
        # ctest does not pass on the log of the test on Windows, so run it directly
        exe = next(pathlib.Path("build").rglob("testpasskeyprovider.exe"))
        log = pathlib.Path("mutation.txt").resolve()
        log.unlink(missing_ok=True)
        code = subprocess.run([str(exe.resolve()), "-o", f"{log},txt"], timeout=120).returncode
        text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
        caught = code != 0 and f"FAIL!  : TestPasskeyProvider::{test}" in text
        print(f"{'caught' if caught else 'MISSED'}: {test} (exit code {code})", flush=True)
        if not caught:
            print(exe, text[-3000:], sep="\n", flush=True)
        missed += not caught
    finally:
        open(path, "w", encoding="utf-8", newline="").write(original)
sys.exit(1 if missed else 0)
