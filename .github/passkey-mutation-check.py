"""Breaks the code on purpose and checks that the matching test notices. Restores the sources afterwards."""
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
        result = subprocess.run(["ctest", "--test-dir", "build", "-C", "Release", "-R", "^testpasskeyprovider$",
                                 "--output-on-failure", "--no-tests=error"], capture_output=True, text=True)
        caught = result.returncode != 0 and f"FAIL!  : TestPasskeyProvider::{test}" in result.stdout
        print(f"{'caught' if caught else 'MISSED'}: {test}", flush=True)
        missed += not caught
    finally:
        open(path, "w", encoding="utf-8", newline="").write(original)
sys.exit(1 if missed else 0)
