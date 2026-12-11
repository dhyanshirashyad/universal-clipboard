# ADR — Native companion and a common wire protocol

Use a hybrid architecture. Keep the Python transport, trust store, policy engine, file transfers, history and native Windows clipboard adapter. Implement the existing authenticated transport in a Kotlin protocol package that can run on the JVM without Android framework classes. Keep Android credential storage, discovery, lifecycle, clipboard access and UI at the application boundary. Use shared deterministic protocol fixtures and a live test against the Windows transport.

A shared core in Python would add a Python runtime to the APK and complicate access to Android Keystore, NSD and clipboard lifecycle. Rewriting both applications to share a new compiled core would risk Windows regressions and delay the Android acceptance test. Native implementations of a documented protocol can be independently packaged and adopted by future platforms. They require a conformance suite to control drift.

The Android text profile uses the same TLS 1.3, Ed25519, X25519, HKDF and ChaCha20-Poly1305 as Windows. The Android client verifies a full SHA-256 certificate pin from a Windows invitation before revealing a pairing proof. Discovery and manual readdressing can suggest endpoints for an already pinned peer. Each phone installation has a distinct identity. Windows continues to accept established desktop profiles, and older Windows versions can continue desktop-to-desktop sync.

The Android client initiates connections. The Windows transport serves those links, and both endpoints can send text on an authenticated link. Direct Android-to-Android connectivity will need a native listener and responder, plus platform-specific lifecycle validation. The protocol requires no cloud service or transitive trust.
