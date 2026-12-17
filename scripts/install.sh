#!/usr/bin/env sh
# AegisTransit POSIX Installer (Linux & macOS)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/behzatkarnell/aegis-transit/main/scripts/install.sh | sh
# Environment overrides:
#   AEGIS_VERSION     - Tag to install (e.g. v0.1.0); defaults to latest GitHub release
#   AEGIS_INSTALL_DIR - Target bin directory; defaults to ~/.local/bin (or /usr/local/bin if root)

set -eu

REPO="behzatkarnell/aegis-transit"
BIN_NAME="aegis"

say() {
    printf '%s\n' "$*"
}

err() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || err "Required command '$1' was not found in PATH."
}

download_file() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 --proto '=https' --tlsv1.2 -o "$dest" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        err "Neither 'curl' nor 'wget' is available to download release artifacts."
    fi
}

compute_sha256() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print $1}'
    else
        err "Neither 'sha256sum' nor 'shasum' is available to verify artifact integrity."
    fi
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"

    case "$os" in
        Linux)
            case "$arch" in
                x86_64|amd64) printf '%s\n' "x86_64-unknown-linux-gnu" ;;
                aarch64|arm64) printf '%s\n' "aarch64-unknown-linux-gnu" ;;
                *) err "Unsupported Linux architecture: $arch" ;;
            esac
            ;;
        Darwin)
            case "$arch" in
                x86_64) printf '%s\n' "x86_64-apple-darwin" ;;
                arm64|aarch64) printf '%s\n' "aarch64-apple-darwin" ;;
                *) err "Unsupported macOS architecture: $arch" ;;
            esac
            ;;
        *)
            err "Unsupported operating system: $os (use scripts/install.ps1 on Windows)"
            ;;
    esac
}

main() {
    need_cmd uname
    need_cmd tar
    need_cmd awk
    need_cmd mktemp

    target="$(detect_target)"

    if [ -n "${AEGIS_INSTALL_DIR:-}" ]; then
        install_dir="$AEGIS_INSTALL_DIR"
    elif [ "$(id -u)" -eq 0 ]; then
        install_dir="/usr/local/bin"
    else
        install_dir="${HOME:-}/.local/bin"
    fi

    [ -n "$install_dir" ] || err "Unable to determine install directory; set AEGIS_INSTALL_DIR."

    if [ -n "${AEGIS_VERSION:-}" ]; then
        case "$AEGIS_VERSION" in
            v*) tag="$AEGIS_VERSION" ;;
            *) tag="v$AEGIS_VERSION" ;;
        esac
        base_url="https://github.com/${REPO}/releases/download/${tag}"
    else
        base_url="https://github.com/${REPO}/releases/latest/download"
    fi

    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "$tmp_dir"' EXIT INT TERM

    sums_file="${tmp_dir}/SHA256SUMS.txt"
    say "Fetching checksum manifest from ${base_url}/SHA256SUMS.txt ..."
    download_file "${base_url}/SHA256SUMS.txt" "$sums_file"

    if [ -n "${tag:-}" ]; then
        archive_name="${BIN_NAME}-${tag}-${target}.tar.gz"
    else
        archive_name="$(awk -v tgt="-${target}.tar.gz" '$2 ~ tgt "$" { print $2; exit }' "$sums_file")"
        [ -n "$archive_name" ] || err "Could not locate release archive for target '${target}' in SHA256SUMS.txt."
    fi

    expected_sha="$(awk -v name="$archive_name" '$2 == name { print $1; exit }' "$sums_file" | tr '[:upper:]' '[:lower:]')"
    [ -n "$expected_sha" ] || err "No SHA-256 entry found for '${archive_name}' in SHA256SUMS.txt."

    archive_path="${tmp_dir}/${archive_name}"
    say "Downloading ${archive_name} ..."
    download_file "${base_url}/${archive_name}" "$archive_path"

    actual_sha="$(compute_sha256 "$archive_path" | tr '[:upper:]' '[:lower:]')"
    if [ "$actual_sha" != "$expected_sha" ]; then
        err "SHA-256 verification failed for ${archive_name} (expected ${expected_sha}, got ${actual_sha})."
    fi
    say "Verified SHA-256: ${actual_sha}"

    extract_dir="${tmp_dir}/extract"
    mkdir -p "$extract_dir"
    tar -xzf "$archive_path" -C "$extract_dir"

    bin_src="$(find "$extract_dir" -type f -name "$BIN_NAME" | head -n 1)"
    [ -n "$bin_src" ] || err "Binary '${BIN_NAME}' not found inside ${archive_name}."

    mkdir -p "$install_dir"
    cp "$bin_src" "${install_dir}/${BIN_NAME}"
    chmod +x "${install_dir}/${BIN_NAME}"

    say ""
    say "Installed AegisTransit CLI to: ${install_dir}/${BIN_NAME}"
    "${install_dir}/${BIN_NAME}" --version

    case ":${PATH:-}:" in
        *":${install_dir}:"*) ;;
        *)
            say ""
            say "Note: '${install_dir}' is not currently in your PATH."
            say "Add it to your shell profile:"
            say "  export PATH=\"${install_dir}:\$PATH\""
            ;;
    esac

    say ""
    say "Quickstart:"
    say "  aegis keygen --out alice.secret.json"
    say "  aegis demo-chaos"
    say "  aegis dashboard --listen 127.0.0.1:7070"
}

main "$@"
