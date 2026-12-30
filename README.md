# N Ultimate Protection Maker — GitHub Auto Build System

**Owner:** Mr TK  
**Offline Android App:** Native Kotlin + Jetpack Compose + Material 3 + Room + DataStore + Google `apksig`

This repository is pre-configured for **zero-manual-configuration GitHub Actions APK building**. Push to `main` or `master` (or trigger manually from **Actions → Android Auto Build (Mr TK)**) to automatically build, sign (V1 + V2 + V3), cryptographically verify, and download **Debug**, **Release**, and optional **Unsigned** APKs.

---

## Project Compatibility Matrix

| Component | Detected Version |
| :--- | :--- |
| **JDK (CI)** | Java 21 (Temurin) |
| **Java Target** | Java 11 (`sourceCompatibility` / `targetCompatibility`) |
| **Gradle Wrapper** | `9.3.1` (`gradle-9.3.1-bin.zip`) |
| **Android Gradle Plugin (AGP)** | `9.1.1` |
| **Kotlin / KSP** | Kotlin `2.4.21` / KSP `2.3.14` |
| **SDK** | `minSdk 24` / `compileSdk 37` / `targetSdk 37` |
| **Module / Namespace** | `:app` / `com.example` |
| **Application ID** | `com.example` (preserved from existing project) |
| **Version** | `versionName = "1.0"` / `versionCode = 1` |

---

## 1. Quick GitHub Upload Guide

1. Create a new repository on GitHub (Private or Public).
2. Push this entire project directory to `main` (or `master`):
   ```bash
   git init
   git add .
   git commit -m "Initial commit: N Ultimate Protection Maker + Auto Build CI"
   git branch -M main
   git remote add origin https://github.com/<YOUR_USERNAME>/<YOUR_REPO>.git
   git push -u origin main
   ```
   *(Or use AI Studio's built-in **GitHub** export button directly.)*
3. `.gitignore` automatically blocks private keystores (`*.jks`, `*.keystore`, `*.p12`, `*.pfx`), `.env`, `local.properties`, and APK binaries from ever being committed.

---

## 2. How to Download Generated APKs

1. Open your GitHub repository → click the **Actions** tab.
2. Select the latest **Android Auto Build (Mr TK)** workflow run.
3. Wait for the green checkmark (Build & Verify Android APKs).
4. Scroll to the **Artifacts** section at the bottom:
   - `N-Protect-Debug-v1.0-b1` — Installable Debug APK
   - `N-Protect-Release-v1.0-b1-temp-ci` — Release APK auto-signed with temporary `CN=Mr TK` key (V1 + V2 + V3)
   - `N-Protect-Unsigned-v1.0-b1` — Unsigned APK (when manually dispatched with `build_type = unsigned`)
5. Unzip the downloaded artifact. You will also find `SHA256SUMS.txt` and `BUILD_INFO.txt`.

---

## 3. Signing System — Temporary CI Key vs Personal Release Key

### Automatic Temporary CI Signing (Default — Zero Setup)
When no GitHub signing secrets are configured:
- GitHub Actions generates an ephemeral 30-day RSA-2048 keystore inside the runner temp directory:
  - **Subject DN:** `CN=Mr TK, OU=GitHub Actions Auto Build, O=Mr TK, C=BD`
  - **Alias:** `mr-tk-auto-build`
  - **Schemes:** **V1 (JAR) + V2 + V3** enabled and verified via Android SDK `apksigner`
  - **Passwords:** Generated randomly per run and masked from logs (`::add-mask::`)
  - **Cleanup:** Deleted automatically at job end (`if: always()`).

> **Important Identity Notice:** Temporary CI APKs are strictly for testing and immediate installation. Because each CI run generates a fresh temporary key, an APK signed with the temporary key **cannot** be updated in-place by an APK signed with a different personal release key.

### Permanent Personal Release Signing (Optional)
To sign Release APKs automatically with your **own permanent release keystore**:
1. Go to GitHub Repo → **Settings → Secrets and variables → Actions → New repository secret**.
2. Add these secrets:
   - `KEYSTORE_BASE64`: Base64 string of your `.jks` or `.p12` keystore (`base64 -w0 your-key.jks`)
   - `STORE_PASSWORD`: Your keystore password
   - `KEY_PASSWORD`: Your key password (defaults to `STORE_PASSWORD` if omitted)
   - `KEY_ALIAS`: Your key alias (defaults to `upload`)
3. Re-run **Android Auto Build (Mr TK)**. The workflow will switch automatically to `mode=personal`.

### Offline Personal Signing of an Unsigned APK
1. In GitHub Actions, click **Run workflow** → choose `build_type = unsigned`.
2. Download `N-Protect-Unsigned-v1.0-b1`.
3. Sign locally on your PC or inside **N Ultimate Protection Maker**:
   ```bash
   zipalign -f -p 4 app-release-unsigned.apk app-aligned.apk
   apksigner sign --ks my-release.jks --ks-key-alias my_alias \
     --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true \
     --out app-release-signed.apk app-aligned.apk
   apksigner verify --verbose --print-certs app-release-signed.apk
   ```

---

## 4. Troubleshooting

| Issue | Solution |
| :--- | :--- |
| **`platforms;android-37` unavailable on older runner** | Workflow automatically falls back to `android-36` / `android-35` if API 37 isn't published yet; adjust `compileSdk` in `app/build.gradle.kts` if required. |
| **`google-services.json is missing` warning** | Expected and harmless! This app is 100% offline with zero Firebase dependencies (`MissingGoogleServicesStrategy.WARN`). |
| **`App not installed` on phone/tablet** | Uninstall any previous build signed with a different key (debug vs temp-ci vs personal key) before installing. |
| **Gradle `gradlew: Permission denied`** | Workflow automatically runs `chmod +x ./gradlew`. Locally run `chmod +x gradlew`. |
| **No APK artifact shown** | Only uploaded if Gradle build AND `apksigner verify` pass completely. Check the failing step log in **Actions**. |

---

## 5. Offline App Disclaimer

Use **N Ultimate Protection Maker** only on APKs you own or are authorized to inspect and re-sign. Android Runtime requires executable DEX bytecode to remain accessible; the app performs real structural inspection, integrity manifest hashing, page-aligned repackaging, and real V1/V2/V3 signing via Google `apksig`.
