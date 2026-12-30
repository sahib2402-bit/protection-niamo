# N Ultimate Protection Maker — গিটহাব অটো বিল্ড সিস্টেম

**মালিক (Owner):** Mr TK  
**অফলাইন Android অ্যাপ:** Kotlin + Jetpack Compose + Material 3 + Room + DataStore + Google `apksig`

এই প্রজেক্টটি **কোনো ম্যানুয়াল Gradle/YAML কোড ছাড়াই** সরাসরি GitHub Actions-এ অটোমেটিক APK বিল্ড করার জন্য প্রস্তুত করা হয়েছে। `main` বা `master` ব্রাঞ্চে কোড পুশ করলেই (অথবা **Actions → Android Auto Build (Mr TK)** থেকে ম্যানুয়ালি চালালেই) স্বয়ংক্রিয়ভাবে **Debug**, **Release**, এবং চাইলে **Unsigned** APK তৈরি, **V1 + V2 + V3** সাইনিং, ভেরিফিকেশন এবং ডাউনলোডযোগ্য Artifact আপলোড হবে।

---

## প্রজেক্ট কম্প্যাটিবিলিটি তথ্য

| উপাদান | ডিটেক্টেড ভার্সন |
| :--- | :--- |
| **JDK (GitHub CI)** | Java 21 (Temurin) |
| **Java Target** | Java 11 |
| **Gradle Wrapper** | `9.3.1` |
| **Android Gradle Plugin (AGP)** | `9.1.1` |
| **Kotlin / KSP** | Kotlin `2.4.21` / KSP `2.3.14` |
| **SDK** | `minSdk 24` / `compileSdk 37` / `targetSdk 37` |
| **মডিউল / Namespace** | `:app` / `com.example` |
| **Application ID** | `com.example` (অপরিবর্তিত রাখা হয়েছে) |
| **ভার্সন** | `versionName = "1.0"` / `versionCode = 1` |

---

## ১. GitHub-এ আপলোড করার নিয়ম

1. GitHub-এ একটি নতুন রিপোজিটরি তৈরি করুন।
2. নিচের কমান্ড দিয়ে পুরো প্রজেক্ট আপলোড করুন:
   ```bash
   git init
   git add .
   git commit -m "Initial commit: N Ultimate Protection Maker + Auto Build CI"
   git branch -M main
   git remote add origin https://github.com/<YOUR_USERNAME>/<YOUR_REPO>.git
   git push -u origin main
   ```
   *(অথবা AI Studio-র বিল্ট-ইন **GitHub** বাটন ব্যবহার করেও সরাসরি পুশ করতে পারেন।)*
3. `.gitignore` স্বয়ংক্রিয়ভাবে আপনার প্রাইভেট কী-স্টোর (`*.jks`, `*.keystore`, `*.p12`, `*.pfx`), পাসওয়ার্ড, `.env`, `local.properties` ও APK ফাইলগুলো GitHub-এ আপলোড হওয়া থেকে সুরক্ষিত রাখবে।

---

## ২. GitHub Actions থেকে APK ডাউনলোড করার নিয়ম

1. আপনার GitHub রিপোজিটরি খুলে **Actions** ট্যাবে যান।
2. সর্বশেষ **Android Auto Build (Mr TK)** রানে ক্লিক করুন।
3. সবুজ টিক চিহ্ন (Success) দেখালে নিচের **Artifacts** অংশে যান:
   - `N-Protect-Debug-v1.0-b1` — Debug APK
   - `N-Protect-Release-v1.0-b1-temp-ci` — `CN=Mr TK` টেম্পোরারি কী দিয়ে V1/V2/V3 সাইন করা Release APK
   - `N-Protect-Unsigned-v1.0-b1` — Unsigned APK (যখন ম্যানুয়ালি `build_type = unsigned` সিলেক্ট করবেন)
4. ZIP ফাইলটি ডাউনলোড করে এক্সট্রাক্ট করলেই APK-এর সাথে `SHA256SUMS.txt` ও `BUILD_INFO.txt` পাবেন।

---

## ৩. সাইনিং সিস্টেম — টেম্পোরারি CI কী বনাম ব্যক্তিগত রিলিজ কী

### স্বয়ংক্রিয় টেম্পোরারি CI সাইনিং (ডিফল্ট — কোনো সেটআপ লাগবে না)
আপনি যদি GitHub Secrets সেট না করেন:
- GitHub Actions প্রতিবার রানের সময় একটি ৩০ দিনের টেম্পোরারি RSA-2048 কী-স্টোর তৈরি করবে:
  - **Subject DN:** `CN=Mr TK, OU=GitHub Actions Auto Build, O=Mr TK, C=BD`
  - **Alias:** `mr-tk-auto-build`
  - **Signature Schemes:** **V1 (JAR) + V2 + V3** (সত্যিকারের `apksigner` দ্বারা যাচাইকৃত)
  - **পাসওয়ার্ড:** প্রতিবার র‍্যান্ডমলি তৈরি হয় এবং লগে হাইড (`::add-mask::`) থাকে।
  - **নিরাপত্তা:** বিল্ড শেষে টেম্পোরারি কী ও পাসওয়ার্ড সম্পূর্ণ মুছে ফেলা হয়।

> **জরুরি সতর্কতা:** টেম্পোরারি CI কী কেবল তাৎক্ষণিক ইনস্টল ও টেস্ট করার জন্য। এটি আপনার স্থায়ী ব্যক্তিগত রিলিজ কী নয়। আলাদা কী দিয়ে সাইন করা APK সরাসরি আগের অ্যাপের ওপর আপডেট করা যাবে না—আগেরটি আনইনস্টল করে নতুনটি ইনস্টল করতে হবে।

### স্থায়ী ব্যক্তিগত রিলিজ কী দিয়ে অটো সাইনিং (ঐচ্ছিক)
GitHub Repo → **Settings → Secrets and variables → Actions** গিয়ে নিচের Secret-গুলো যোগ করুন:
- `KEYSTORE_BASE64`: আপনার `.jks` বা `.p12` ফাইলের Base64 টেক্সট (`base64 -w0 your-key.jks`)
- `STORE_PASSWORD`: কী-স্টোর পাসওয়ার্ড
- `KEY_PASSWORD`: কী পাসওয়ার্ড (ফাঁকা থাকলে `STORE_PASSWORD` ব্যবহার হবে)
- `KEY_ALIAS`: আপনার কী Alias (ডিফল্ট `upload`)

### Unsigned APK তৈরি ও পরে নিজে সাইন করা
1. GitHub Actions → **Android Auto Build (Mr TK)** → **Run workflow** → `build_type = unsigned` বেছে নিন।
2. ডাউনলোড করা Unsigned APK আপনার পিসিতে অথবা **N Ultimate Protection Maker** অ্যাপের ভেতর আপনার ব্যক্তিগত কী দিয়ে সাইন করুন।

---

## ৪. সাধারণ সমস্যা ও সমাধান (Troubleshooting)

| সমস্যা | সমাধান |
| :--- | :--- |
| **`google-services.json is missing` ওয়ার্নিং** | এটি স্বাভাবিক ও নিরাপদ—অ্যাপটি সম্পূর্ণ অফলাইন এবং কোনো Firebase ব্যবহার করে না। |
| **ফোনে `App not installed` দেখায়** | ভিন্ন কী দিয়ে সাইন করা আগের সংস্করণটি আনইনস্টল করে তারপর নতুন APK ইনস্টল করুন। |
| **API 37 SDK পাওয়া যায়নি** | ওয়ার্কফ্লো স্বয়ংক্রিয়ভাবে `android-36`/`android-35` ফলব্যাক করে। প্রয়োজনে `app/build.gradle.kts`-এ `compileSdk` সামঞ্জস্য করুন। |
| **Artifact দেখা যাচ্ছে না** | বিল্ড অথবা `apksigner verify` ফেল করলে নিরাপত্তা রক্ষায় কোনো ভুয়া APK আপলোড করা হয় না; Actions লগ দেখুন। |

---

**দায়িত্বশীল ব্যবহার:** শুধুমাত্র আপনার নিজের অথবা অনুমোদিত APK ফাইল বিশ্লেষণ ও রি-সাইন করার জন্য **N Ultimate Protection Maker** ব্যবহার করুন।
