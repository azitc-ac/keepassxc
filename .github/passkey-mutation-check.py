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
    ("src/browser/CtapAuthenticator.cpp",
     "sign(params, accounts.first(), false, false);", "sign(params, accounts.first(), true, false);",
     "testSilentCheckDoesNotConfirm"),
    ("src/browser/CtapAuthenticator.cpp",
     "if (choice < 0 ||", "choice = qMax(choice, 0);\n                 if (", "testDeclined"),
    ("src/browser/CtapAuthenticator.cpp",
     "if (!m_active || serial != m_serial) {", "if (!m_active) {", "testCancel"),
    ("src/browser/CtapAuthenticator.cpp",
     "if (m_saving) {", "if (false) {", "testRequestWhileSaving"),
    ("src/browser/SecurityKeyPolicy.h",
     "state.remoteSession ? inRemoteSessions : inLocalSessions", "isEnabled()", "testPolicy"),
    ("src/browser/SecurityKeyPolicy.h",
     "state.remoteSession ? inRemoteSessions : inLocalSessions", "inRemoteSessions", "testPolicy"),
    ("src/browser/SecurityKeyPolicy.h",
     "state.sessionActive && ", "", "testPolicy"),
    ("src/browser/SecurityKeyPolicy.h",
     "!state.otherUsers && ", "", "testPolicy"),
    ("src/browser/UsbIpSecurityKey.cpp",
     "request.mid(OPERATION_BYTES) != busId\n        ||", "", "testRejectsUnknownBusId"),
    ("src/browser/UsbIpSecurityKey.cpp",
     "only valid once\n    m_server.close();", "only valid once", "testBusIdIsValidOnce"),
    ("src/browser/CtapAuthenticator.cpp",
     "finish(Success, decoyAssertion(rpId));", "finish(InvalidOption);", "testAccountsAreNotRevealed"),
    ("src/browser/CtapAuthenticator.cpp",
     "finish(Success, decoyAssertion(rpId));",
     "finish(findAccounts(rpId, {}).isEmpty() ? NoCredentials : Success, decoyAssertion(rpId));",
     "testAccountsAreNotRevealed"),
    ("src/browser/CtapAuthenticator.cpp",
     "finish(Success, decoyAssertion(rpId));", "whenUnlocked([this, rpId] { finish(Success, decoyAssertion(rpId)); });",
     "testSilentCheckDoesNotUnlock"),
    ("src/browser/CtapAuthenticator.cpp",
     "if (accounts.isEmpty() && !allowed.isEmpty()) {", "if (accounts.isEmpty()) {", "testAccountsAreNotRevealed"),
    ("src/browser/PasskeyAppRequests.cpp",
     "choice < 0 || choice >= count ? declined(type) : accepted(choice)", "accepted(qMax(choice, 0))",
     "testAppNeedsConsent"),
    ("src/browser/PasskeyAppRequests.cpp",
     "if (type == \"get_assertion\") {", "if (false) {", "testAppNeedsConsent"),
    ("src/browser/PasskeyAppRequests.cpp",
     "if (m_retired && type == \"get_credentials\") {", "if (false) {", "testAppIsRetired"),
    ("src/browser/PasskeyAppRequests.cpp",
     "} else if (m_retired) {", "} else if (false) {", "testAppIsRetired"),
    ("src/browser/PasskeyAppRequests.cpp",
     "response[\"status\"] = \"ready\";", "", "testAppIsRetired"),
    ("src/browser/PasskeyAppRequests.cpp",
     "if (target.isEmpty()) {", "if (false) {", "testAppSavesToShownDatabase"),
    ("src/browser/PasskeyAppRequests.cpp",
     "prompt.replacedEntry = ", "const auto unused = ", "testAppShowsReplacedEntry"),
    ("src/browser/PasskeyProviderHandler.cpp",
     "    return newest;", "    return nullptr;", "testOnePasskeyPerAccount"),
    ("src/browser/PasskeyProviderHandler.cpp",
     "if (rpId.isEmpty() || userHandle.isEmpty()) {", "if (rpId.isEmpty()) {", "testOnePasskeyPerAccount"),
    ("src/browser/PasskeyProviderHandler.cpp",
     "entry != picked && excluded", "false && excluded", "testExcludedCredential"),
    ("src/browser/PasskeyProviderHandler.cpp",
     "entry != picked && excluded", "excluded", "testAppShowsExistingEntry"),
    ("src/browser/PasskeyAppRequests.cpp",
     "prompt.existingEntry = ", "const auto unused = ", "testAppShowsExistingEntry"),
    ("src/browser/CtapAuthenticator.cpp",
     "prompt.existingEntry = ", "const auto unused = ", "testExcludedPasskeyNeedsConsent"),
    ("src/browser/CtapAuthenticator.cpp",
     "if (entry && prompt.existingEntry.isEmpty()) {", "if (entry) {", "testExcludedPasskeyNeedsConsent"),
    ("src/browser/PasskeyConfirmation.cpp",
     "if (prompt.existingEntry.isEmpty()) {", "if (true) {", "testExistingPasskey"),
    ("src/browser/PasskeyProviderHandler.cpp",
     "delete entry.data();", "", "testFailedSaveIsUndone"),
    ("src/browser/PasskeyProviderHandler.cpp",
     "entry->copyDataFrom(previous.data());", "", "testFailedSaveIsUndone"),
    ("src/browser/PasskeyProviderHandler.cpp",
     "return text.replace('{', '(').replace('}', ')');", "return text;", "testPlaceholders"),
    ("src/browser/PasskeyProviderHandler.cpp",
     'request["userPresent"].toBool()', 'request["userPresent"].toBool(true)', "testPresenceIsNotAssumed"),
    ("src/browser/PasskeyConfirmation.cpp",
     "    m_tooEarly.setRemainingTime(CONFIRM_DELAY);\n    return true;", "    return false;", "testTypingDoesNotConfirm"),
    ("src/browser/ForegroundDialog.cpp",
     "if (!widget->windowFlags().testFlag(Qt::WindowStaysOnTopHint)) {", "if (true) {", "testStaysOnTop"),
    ("src/browser/PasskeyConfirmation.cpp",
     "    m_verified.clear();", "", "testVerification"),
    ("src/browser/PasskeyConfirmation.cpp",
     "Verification::Password : Verification::Unlock;", "Verification::Password : Verification::Done;", "testNoPassword"),
    ("src/browser/PasskeyConfirmation.cpp",
     "        m_dialog.clear();", "", "testNewPromptDeclinesOldOne"),
    ("src/browser/SecurityKeyDevice.cpp",
     "m_context.moveToThread(&m_thread);", "m_context.moveToThread(&m_thread);\n    connect(this, &SecurityKeyDevice::requestReceived, &m_context, [] { QThread::msleep(1500); });",
     "testRespondsWhileBusy"),
]
missed = 0
for path, old, new, test in MUTATIONS:
    original = open(path, encoding="utf-8", newline="").read()
    assert original.count(old) == 1, (path, old)
    try:
        open(path, "w", encoding="utf-8", newline="").write(original.replace(old, new))
        suite = next(s for s in ("TestPasskeyProvider", "TestSecurityKey", "TestPasskeyConfirmation")
                     if f"void {s}::{test}()" in open(f"tests/{s}.cpp", encoding="utf-8").read())
        subprocess.run(["cmake", "--build", "build", "--config", "Release", "--target", suite.lower(),
                        "--parallel"], check=True, stdout=subprocess.DEVNULL)
        # ctest does not pass on the log of the test on Windows, so run it directly
        exe = next(pathlib.Path("build").rglob(f"{suite.lower()}.exe"))
        log = pathlib.Path("mutation.txt").resolve()
        log.unlink(missing_ok=True)
        code = subprocess.run([str(exe.resolve()), "-o", f"{log},txt"], timeout=120).returncode
        text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
        caught = code != 0 and f"FAIL!  : {suite}::{test}" in text
        print(f"{'caught' if caught else 'MISSED'}: {test} (exit code {code})", flush=True)
        if not caught:
            print(exe, text[-3000:], sep="\n", flush=True)
        missed += not caught
    finally:
        open(path, "w", encoding="utf-8", newline="").write(original)
sys.exit(1 if missed else 0)
