# Build and install V0.10

## Windows x64

Use Windows, CPython 3.13.17 x64, and the pinned distributions in `packaging/windows-build-lock.txt`. Run the following from the repository root.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r packaging/windows-build-lock.txt
.\packaging\build_windows.ps1
```

The build outputs the standalone EXE, a portable ZIP, native library inventory, notices, and SHA-256 checksums in `dist`. Verify the hash before launching. Extract the ZIP first if using it. Start `UniversalClipboard.exe` with an ordinary user account. Allow the app through Windows Firewall on the private network if prompted. For a fresh acceptance profile, use the existing Windows profile options in the [Windows guide](WINDOWS_INSTALLATION_GUIDE.md).

## Android

Use JDK 21 or 17, the pinned Gradle wrapper, Android SDK platform `platforms;android-37.0` and `build-tools;36.0.0`. Set `ANDROID_HOME` to the SDK directory.

```powershell
Set-Location android
.\gradlew.bat --no-daemon :app:assembleDebug :app:testDebugUnitTest
```

The APK appears at `android/app/build/outputs/apk/debug/app-debug.apk`. Use SDK `apksigner verify --verbose --print-certs <apk>` and record its SHA-256. The stable application ID is `com.dhyanshirashyad.universalclipboard`. Debug APKs are test-signed. Preserve the exact test signing key to deliver in-place updates, and keep signing keys and passwords outside the repository and artifacts. A different signer requires uninstalling the earlier app, which deletes trust and the phone identity. Release signing can use an owner-managed offline key with Android SDK `apksigner` on the aligned unsigned release APK.

On the phone, open the APK from the chosen file manager and approve the system install prompts. If prompted, allow that installer to install unknown apps for this installation. The app works without development tools. Android 17 requests Nearby devices/LAN access before discovery or manual connections. Camera access is requested when scanning a QR. The invitation can instead be entered in the app.

## Tests

Set `PYTHONPATH` to the repository's `src` directory before running Python tests, and set `UCLIP_TEST_PYTHON` to the Python executable containing the pinned dependencies before running the Gradle tests. The latter enables a real Kotlin client against the production Python transport and a virtual clipboard. For native Android instrumentation, run `:app:connectedDebugAndroidTest` against a development device or emulator. For owner validation use the system installer and the [physical checklist](PHYSICAL_VALIDATION_V010.md).
