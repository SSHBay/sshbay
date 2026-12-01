#!/usr/bin/env bash
set -euo pipefail

# SSHBay release installer for WSL / Windows Git Bash and upcoming native macOS / Linux builds.
# Verifies every downloaded package against SHA256SUMS.txt before running or saving.

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]

Options:
  --version <tag>     Pin a specific release tag (e.g. v0.1.0), skipping GitHub API lookup
  --format <fmt>      Package format (Windows/WSL: exe [default] or msi; Linux: appimage or deb; macOS: dmg)
  --silent            Run installer silently where supported
  --download-only     Download and verify SHA-256 into --out-dir without launching setup
  --out-dir <dir>     Destination directory for --download-only (default: current directory)
  -h, --help          Show this help message
EOF
}

trim() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

is_truthy() {
  local norm
  norm="$(printf '%s' "$(trim "${1:-}")" | tr '[:upper:]' '[:lower:]')"
  case "$norm" in
    1|true|yes) return 0 ;;
    *) return 1 ;;
  esac
}

validate_url() {
  local url="$1"
  local reject_query="${2:-0}"
  if [[ "$url" == *$'\n'* || "$url" == *$'\r'* || "$url" == *"@"* ]]; then
    echo "Error: blocked unsupported URL '$url' (must use https://)." >&2
    exit 1
  fi
  if [[ "$reject_query" -eq 1 && ( "$url" == *"?"* || "$url" == *"#"* ) ]]; then
    echo "Error: blocked unsupported releases URL '$url' (query/fragment not allowed)." >&2
    exit 1
  fi
  if [[ "$url" =~ ^https://[^[:space:]/]+(/[^[:space:]]*)?$ ]] || [[ "$url" =~ ^http://127\.0\.0\.1:[0-9]+(/[^[:space:]]*)?$ ]]; then
    return 0
  fi
  echo "Error: blocked unsupported URL '$url' (must use https://)." >&2
  exit 1
}

validate_asset_name() {
  local name="$1"
  if [[ ! "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || [[ "$name" == *".."* ]]; then
    echo "Error: rejected unsafe release asset filename '${name}'." >&2
    exit 1
  fi
}

curl_fetch() {
  local url="$1"
  shift
  if [[ "$url" == https://* ]]; then
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -H 'User-Agent: sshbay-installer' "$@" "$url"
  else
    curl -fsSL --proto '=http,https' --proto-redir '=http,https' -H 'User-Agent: sshbay-installer' "$@" "$url"
  fi
}

compute_sha256() {
  local file_path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file_path" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file_path" | awk '{print tolower($1)}'
  else
    echo "Error: neither sha256sum nor shasum is installed." >&2
    exit 1
  fi
}

lookup_checksum() {
  local sums_file="$1"
  local target="$2"
  awk -v target="$target" '
    BEGIN { found = ""; conflict = 0 }
    {
      sub(/\r$/, "")
      if (length($1) == 64 && $1 ~ /^[a-fA-F0-9]+$/) {
        hash = tolower($1)
        name = $0
        sub(/^[a-fA-F0-9]+[[:space:]]+\*?/, "", name)
        sub(/[[:space:]]+$/, "", name)
        if (name == target) {
          if (found != "" && found != hash) {
            conflict = 1
          }
          found = hash
        }
      }
    }
    END {
      if (conflict) {
        print "CONFLICT"
        exit 2
      }
      if (found != "") print found
    }
  ' "$sums_file"
}

find_matching_asset() {
  local sums_file="$1"
  local pattern="$2"
  awk -v pat="$pattern" '
    {
      sub(/\r$/, "")
      if (length($1) == 64 && $1 ~ /^[a-fA-F0-9]+$/) {
        name = $0
        sub(/^[a-fA-F0-9]+[[:space:]]+\*?/, "", name)
        sub(/[[:space:]]+$/, "", name)
        if (name ~ pat) {
          print name
          exit 0
        }
      }
    }
  ' "$sums_file"
}

detect_os() {
  if [[ -n "${SSHBAY_OS_OVERRIDE:-}" ]]; then
    printf '%s' "$(trim "${SSHBAY_OS_OVERRIDE}")" | tr '[:upper:]' '[:lower:]'
    return
  fi

  local uname_s
  uname_s="$(uname -s)"
  case "$uname_s" in
    Darwin)
      printf 'darwin'
      ;;
    MINGW*|MSYS*|CYGWIN*)
      printf 'windows'
      ;;
    Linux)
      if [[ -n "${WSL_DISTRO_NAME:-}" ]] || [[ -n "${WSL_INTEROP:-}" ]] \
        || [[ -f /proc/sys/fs/binfmt_misc/WSLInterop ]] \
        || [[ -f /proc/sys/fs/binfmt_misc/WSLInterop-late ]] \
        || { grep -qiE 'microsoft.*wsl|wsl2' /proc/version 2>/dev/null && command -v wslpath >/dev/null 2>&1; }; then
        printf 'wsl'
      else
        printf 'linux'
      fi
      ;;
    *)
      printf 'unknown'
      ;;
  esac
}

detect_arch() {
  if [[ -n "${SSHBAY_ARCH_OVERRIDE:-}" ]]; then
    printf '%s' "$(trim "${SSHBAY_ARCH_OVERRIDE}")" | tr '[:upper:]' '[:lower:]'
    return
  fi

  case "$(uname -m)" in
    x86_64|amd64) printf 'x64' ;;
    arm64|aarch64) printf 'arm64' ;;
    *) printf 'unknown' ;;
  esac
}

version="${SSHBAY_VERSION:-}"
format="${SSHBAY_FORMAT:-}"
silent=0
download_only=0
out_dir="${SSHBAY_OUT_DIR:-}"

if is_truthy "${SSHBAY_SILENT:-}"; then silent=1; fi
if is_truthy "${SSHBAY_DOWNLOAD_ONLY:-}"; then download_only=1; fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      [[ $# -ge 2 ]] || { echo "Error: --version requires a value." >&2; exit 1; }
      version="$2"
      shift 2
      ;;
    --format)
      [[ $# -ge 2 ]] || { echo "Error: --format requires a value." >&2; exit 1; }
      format="$2"
      shift 2
      ;;
    --silent)
      silent=1
      shift
      ;;
    --download-only)
      download_only=1
      shift
      ;;
    --out-dir)
      [[ $# -ge 2 ]] || { echo "Error: --out-dir requires a value." >&2; exit 1; }
      out_dir="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown option '$1'." >&2
      usage >&2
      exit 1
      ;;
  esac
done

command -v curl >/dev/null 2>&1 || { echo "Error: curl is required." >&2; exit 1; }

releases_url="$(trim "${SSHBAY_RELEASES_URL:-https://github.com/SSHBay/sshbay/releases}")"
releases_url="${releases_url%/}"
api_url="$(trim "${SSHBAY_API_URL:-https://api.github.com/repos/SSHBay/sshbay/releases/latest}")"

validate_url "$releases_url" 1
validate_url "$api_url" 0

version="$(trim "$version")"
if [[ -z "$version" ]]; then
  echo "Resolving latest SSHBay release tag from GitHub..."
  api_json="$(curl_fetch "$api_url")"
  tag_re='"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)"'
  if [[ "$api_json" =~ $tag_re ]]; then
    version="$(trim "${BASH_REMATCH[1]}")"
  else
    echo "Error: could not resolve latest release tag from $api_url." >&2
    exit 1
  fi
fi

if [[ ! "$version" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9._-]+)?$ ]]; then
  echo "Error: invalid SSHBay version tag '$version'." >&2
  exit 1
fi

if [[ "$version" == v* ]]; then
  tag="$version"
  ver="${version#v}"
else
  tag="v$version"
  ver="$version"
fi

os_kind="$(detect_os)"
arch_kind="$(detect_arch)"

tmp_base="${TMPDIR:-/tmp}"
tmp_base="${tmp_base%/}"
tmp_dir="$(mktemp -d "${tmp_base:-/tmp}/sshbay-install.XXXXXX")"
wsl_stage_dir=""
cleanup() {
  if [[ -n "$tmp_dir" && -d "$tmp_dir" ]]; then
    rm -rf "$tmp_dir"
  fi
  if [[ -n "$wsl_stage_dir" && -d "$wsl_stage_dir" ]]; then
    rm -rf "$wsl_stage_dir"
  fi
}
trap cleanup EXIT INT TERM

sums_url="${releases_url}/download/${tag}/SHA256SUMS.txt"
sums_file="${tmp_dir}/SHA256SUMS.txt"

echo "Downloading SHA256SUMS.txt (${tag})..."
curl_fetch "$sums_url" -o "$sums_file"

asset_name=""
fmt_norm="$(printf '%s' "$(trim "$format")" | tr '[:upper:]' '[:lower:]')"

case "$os_kind" in
  wsl|windows)
    case "${fmt_norm:-exe}" in
      exe|nsis)
        fmt_norm="exe"
        asset_name="SSHBay_${ver}_x64-setup.exe"
        ;;
      msi)
        fmt_norm="msi"
        asset_name="SSHBay_${ver}_x64_en-US.msi"
        ;;
      *)
        echo "Error: unsupported Windows installer format '${format}'. Use 'exe' or 'msi'." >&2
        exit 1
        ;;
    esac
    ;;
  darwin)
    case "${fmt_norm:-dmg}" in
      dmg) ;;
      *)
        echo "Error: unsupported macOS package format '${format}'. Use 'dmg'." >&2
        exit 1
        ;;
    esac
    if [[ "$arch_kind" == "arm64" ]]; then
      asset_name="$(find_matching_asset "$sums_file" '(aarch64|arm64).*\\.dmg$')"
    elif [[ "$arch_kind" == "x64" ]]; then
      asset_name="$(find_matching_asset "$sums_file" '(x64|x86_64).*\\.dmg$')"
    else
      echo "Error: unsupported CPU architecture '${arch_kind}'." >&2
      exit 1
    fi
    if [[ -z "$asset_name" ]]; then
      echo "SSHBay ${tag} currently ships native installers for Windows x64 (.exe / .msi)." >&2
      echo "Native macOS (.dmg) and Linux (.deb / .AppImage) desktop builds are Planned (Milestone 6: https://github.com/SSHBay/sshbay/blob/main/docs/FEATURE_ROADMAP.md)." >&2
      exit 1
    fi
    ;;
  linux)
    if [[ "$arch_kind" == "arm64" ]]; then
      arch_pat='(arm64|aarch64)'
    elif [[ "$arch_kind" == "x64" ]]; then
      arch_pat='(amd64|x86_64|x64)'
    else
      echo "Error: unsupported CPU architecture '${arch_kind}'." >&2
      exit 1
    fi
    case "${fmt_norm:-appimage}" in
      deb)
        asset_name="$(find_matching_asset "$sums_file" "${arch_pat}.*\\.deb$")"
        ;;
      appimage)
        asset_name="$(find_matching_asset "$sums_file" "${arch_pat}.*\\.AppImage$")"
        ;;
      *)
        echo "Error: unsupported Linux package format '${format}'. Use 'appimage' or 'deb'." >&2
        exit 1
        ;;
    esac
    if [[ -z "$asset_name" ]]; then
      echo "SSHBay ${tag} currently ships native installers for Windows x64 (.exe / .msi)." >&2
      echo "Native macOS (.dmg) and Linux (.deb / .AppImage) desktop builds are Planned (Milestone 6: https://github.com/SSHBay/sshbay/blob/main/docs/FEATURE_ROADMAP.md)." >&2
      exit 1
    fi
    ;;
  *)
    echo "Error: unsupported operating system '${os_kind}'." >&2
    exit 1
    ;;
esac

validate_asset_name "$asset_name"

expected_hash="$(lookup_checksum "$sums_file" "$asset_name")" || {
  echo "Error: SHA256SUMS.txt for ${tag} contains conflicting checksum entries for ${asset_name}." >&2
  exit 1
}
if [[ -z "$expected_hash" ]]; then
  echo "Error: SHA256SUMS.txt for ${tag} does not contain a checksum entry for ${asset_name}." >&2
  exit 1
fi

asset_url="${releases_url}/download/${tag}/${asset_name}"
asset_path="${tmp_dir}/${asset_name}"

echo "Downloading ${asset_name}..."
curl_fetch "$asset_url" -o "$asset_path"

actual_hash="$(compute_sha256 "$asset_path")"
if [[ "$actual_hash" != "$expected_hash" ]]; then
  echo "Error: SHA-256 verification failed for ${asset_name}. Expected ${expected_hash}, got ${actual_hash}." >&2
  exit 1
fi
echo "Verified SHA-256 (${actual_hash})."

if [[ "$download_only" -eq 1 ]]; then
  target_dir="${out_dir:-.}"
  mkdir -p "$target_dir"
  dest_path="${target_dir}/${asset_name}"
  rm -f "$dest_path"
  cp -f "$asset_path" "$dest_path"
  echo "Saved verified installer to ${dest_path}"
  exit 0
fi

case "$os_kind" in
  wsl)
    win_temp_raw="$(powershell.exe -NoProfile -Command '[System.IO.Path]::GetTempPath()' 2>/dev/null | tr -d '\r\n')"
    if [[ -z "$win_temp_raw" ]]; then
      echo "Error: could not resolve Windows temporary directory from WSL." >&2
      exit 1
    fi
    wsl_temp_dir="$(wslpath -u "$win_temp_raw")"
    if [[ ! -d "$wsl_temp_dir" ]]; then
      echo "Error: resolved Windows temporary directory does not exist: ${wsl_temp_dir}" >&2
      exit 1
    fi
    wsl_stage_dir="$(mktemp -d "${wsl_temp_dir%/}/sshbay-install.XXXXXX")"
    staged_file="${wsl_stage_dir}/${asset_name}"
    cp -f "$asset_path" "$staged_file"
    win_staged="$(wslpath -w "$staged_file")"
    echo "Launching ${asset_name} on Windows host..."
    if [[ "$fmt_norm" == "msi" ]]; then
      rc=0
      if [[ "$silent" -eq 1 ]]; then
        msiexec.exe /i "$win_staged" /passive /norestart || rc=$?
      else
        msiexec.exe /i "$win_staged" || rc=$?
      fi
      if [[ "$rc" -ne 0 && "$rc" -ne 3010 ]]; then
        exit "$rc"
      fi
    else
      if [[ "$silent" -eq 1 ]]; then
        SSHBAY_STAGED_WIN="$win_staged" WSLENV="${WSLENV:+${WSLENV}:}SSHBAY_STAGED_WIN" \
          powershell.exe -NoProfile -Command '$p = Start-Process -FilePath $env:SSHBAY_STAGED_WIN -ArgumentList @("/S") -PassThru; if ($null -eq $p) { exit 1 }; $p.WaitForExit(); $c = $p.ExitCode; $p.Dispose(); exit $c'
      else
        SSHBAY_STAGED_WIN="$win_staged" WSLENV="${WSLENV:+${WSLENV}:}SSHBAY_STAGED_WIN" \
          powershell.exe -NoProfile -Command '$p = Start-Process -FilePath $env:SSHBAY_STAGED_WIN -PassThru; if ($null -eq $p) { exit 1 }; $p.WaitForExit(); $c = $p.ExitCode; $p.Dispose(); exit $c'
      fi
    fi
    echo "SSHBay ${tag} installation complete."
    ;;
  windows)
    win_path="$asset_path"
    if command -v cygpath >/dev/null 2>&1; then
      win_path="$(cygpath -w "$asset_path")"
    fi
    echo "Launching ${asset_name}..."
    if [[ "$fmt_norm" == "msi" ]]; then
      rc=0
      if [[ "$silent" -eq 1 ]]; then
        MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' msiexec.exe /i "$win_path" /passive /norestart || rc=$?
      else
        MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' msiexec.exe /i "$win_path" || rc=$?
      fi
      if [[ "$rc" -ne 0 && "$rc" -ne 3010 ]]; then
        exit "$rc"
      fi
    else
      if [[ "$silent" -eq 1 ]]; then
        MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' "$asset_path" /S
      else
        MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' "$asset_path"
      fi
    fi
    echo "SSHBay ${tag} installation complete."
    ;;
  darwin|linux)
    target_dir="${out_dir:-.}"
    mkdir -p "$target_dir"
    dest_path="${target_dir}/${asset_name}"
    rm -f "$dest_path"
    cp -f "$asset_path" "$dest_path"
    echo "Saved verified package to ${dest_path}"
    ;;
esac
