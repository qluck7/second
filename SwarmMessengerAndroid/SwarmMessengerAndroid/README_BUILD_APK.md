Build APK (Android Studio)

This project contains an Android app version of the swarm messenger. Each instance is both:
- a WebSocket server (listening on the chosen port)
- a WebSocket client (connecting to bootstrap/known peers)

Crypto uses Lazysodium (libsodium) which requires minSdk 24. 
We use:
- com.goterl:lazysodium-android:5.2.0 
- org.java-websocket:Java-WebSocket:1.6.0 

Important build prerequisites
- Android Studio with Android SDK installed
- JDK 17 (Android Gradle Plugin 8.2 uses JDK 17). 

How to build a Debug APK
1) Open the folder "SwarmMessengerAndroid" in Android Studio.
2) Let Gradle sync and download dependencies.
3) Build:
   - Android Studio: Build → Build Bundle(s) / APK(s) → Build APK(s)
   - or CLI: ./gradlew :app:assembleDebug

Where to find the APK
- app/build/outputs/apk/debug/app-debug.apk

Notes about this chat environment
- I couldn't produce the APK binary here because Android SDK/Gradle toolchain isn't available in this runtime.
  The project is ready to build on any standard Android Studio setup.

Using the app
1) Start one reachable node (recommended on VPS with public IP):
   - Nick: seed
   - Port: 8765
   - Public URL: ws://VPS_IP:8765
   - Bootstrap: (empty)
   - Press Start

2) On phones (behind NAT):
   - Bootstrap: ws://VPS_IP:8765
   - Press Start
   - Press "Use" after entering recipient x_fp prefix (see log lines "[peer] ... x_fp=...")

Security note
- Messages are encrypted end-to-end with libsodium crypto_box (Curve25519 + XSalsa20-Poly1305),
  and blocks are signed with crypto_sign (Ed25519).
