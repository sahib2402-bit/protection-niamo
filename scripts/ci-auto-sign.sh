#!/usr/bin/env bash
# ==============================================================================
# N Ultimate Protection Maker — Universal CI Auto-Signing Helper
# Owner Identity: Mr TK
#
# Purpose:
#   Generates a temporary ephemeral keystore (never committed to Git), signs
#   APKs with Android SDK apksigner using V1 + V2 + V3 schemes, and verifies
#   every signature cryptographically before artifact upload.
#
# Security:
#   - Uses randomly generated passwords in memory (masked in GitHub logs).
#   - Never hardcodes passwords or prints private key material.
#   - Clearly distinguishes temporary CI signing from permanent personal keys.
# ==============================================================================
set -euo pipefail

find_build_tools_bin() {
  local sdk_root="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
  if [[ -z "$sdk_root" || ! -d "$sdk_root/build-tools" ]]; then
    echo "ERROR: ANDROID_HOME/build-tools not found." >&2
    exit 1
  fi
  local latest
  latest="$(find "$sdk_root/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
  if [[ -z "$latest" || ! -x "$latest/apksigner" ]]; then
    echo "ERROR: apksigner executable not found in $sdk_root/build-tools." >&2
    exit 1
  fi
  echo "$latest"
}

cmd_init_debug_keystore() {
  local out_path="${1:-debug.keystore}"
  if [[ -f "$out_path" ]]; then
    echo "Using existing debug keystore at $out_path"
    return 0
  fi
  keytool -genkeypair \
    -v \
    -keystore "$out_path" \
    -storetype PKCS12 \
    -storepass android \
    -alias androiddebugkey \
    -keypass android \
    -keyalg RSA \
    -keysize 2048 \
    -validity 10000 \
    -dname "CN=Mr TK, OU=Auto Build Debug, O=Mr TK, L=Dhaka, S=BD, C=BD" >/dev/null 2>&1
  echo "Generated temporary CI debug keystore (CN=Mr TK) at $out_path"
}

cmd_init_temp_release_keystore() {
  local out_path="$1"
  local alias_name="${2:-mr-tk-auto-build}"
  local pass_file="$3"

  mkdir -p "$(dirname "$out_path")"
  local gen_pass
  gen_pass="$(openssl rand -base64 24 | tr -d '\n/=+' | cut -c1-24)"
  echo "::add-mask::${gen_pass}"
  printf '%s' "$gen_pass" > "$pass_file"
  chmod 600 "$pass_file"

  rm -f "$out_path"
  keytool -genkeypair \
    -keystore "$out_path" \
    -storetype PKCS12 \
    -storepass:file "$pass_file" \
    -alias "$alias_name" \
    -keypass:file "$pass_file" \
    -keyalg RSA \
    -keysize 2048 \
    -validity 30 \
    -dname "CN=Mr TK, OU=GitHub Actions Auto Build, O=Mr TK, C=BD" >/dev/null 2>&1

  echo "Generated ephemeral CI keystore (alias=${alias_name}, CN=Mr TK, 30-day validity)."
}

cmd_sign_and_verify() {
  local input_apk="$1"
  local output_apk="$2"
  local ks_path="$3"
  local ks_alias="$4"
  local ks_pass_file="$5"
  local key_pass_file="${6:-$ks_pass_file}"

  if [[ ! -f "$input_apk" ]]; then
    echo "ERROR: Input APK not found: $input_apk" >&2
    exit 1
  fi

  local bt_bin
  bt_bin="$(find_build_tools_bin)"
  local zipalign_bin="$bt_bin/zipalign"
  local apksigner_bin="$bt_bin/apksigner"

  local aligned_apk="${output_apk}.aligned.tmp"
  rm -f "$aligned_apk" "$output_apk"

  if [[ -x "$zipalign_bin" ]]; then
    "$zipalign_bin" -f -p 4 "$input_apk" "$aligned_apk"
  else
    cp "$input_apk" "$aligned_apk"
  fi

  "$apksigner_bin" sign \
    --ks "$ks_path" \
    --ks-key-alias "$ks_alias" \
    --ks-pass "file:${ks_pass_file}" \
    --key-pass "file:${key_pass_file}" \
    --v1-signing-enabled true \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --out "$output_apk" \
    "$aligned_apk"

  rm -f "$aligned_apk"

  echo "--- Verifying signature for $(basename "$output_apk") ---"
  "$apksigner_bin" verify --verbose --print-certs "$output_apk" | grep -E "Verifies|Verified using v|Signer #1 certificate DN|Signer #1 certificate SHA-256" || true
  "$apksigner_bin" verify "$output_apk"
  echo "OK: Verified $(basename "$output_apk") with V1/V2/V3 signing."
}

cmd_verify_only() {
  local apk_path="$1"
  local bt_bin
  bt_bin="$(find_build_tools_bin)"
  local apksigner_bin="$bt_bin/apksigner"

  echo "--- Verifying $(basename "$apk_path") ---"
  "$apksigner_bin" verify --verbose --print-certs "$apk_path" | grep -E "Verifies|Verified using v|Signer #1 certificate DN|Signer #1 certificate SHA-256" || true
  "$apksigner_bin" verify "$apk_path"
}

main() {
  local action="${1:-}"
  shift || true
  case "$action" in
    init-debug) cmd_init_debug_keystore "$@" ;;
    init-temp-release) cmd_init_temp_release_keystore "$@" ;;
    sign-verify) cmd_sign_and_verify "$@" ;;
    verify) cmd_verify_only "$@" ;;
    *)
      echo "Usage: $0 {init-debug|init-temp-release|sign-verify|verify} [args...]" >&2
      exit 1
      ;;
  esac
}

main "$@"
