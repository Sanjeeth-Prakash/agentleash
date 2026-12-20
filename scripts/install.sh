#!/bin/sh
# Installs AgentLeash on macOS or Linux: downloads the latest release, checks its SHA-256 and puts the
# program in ~/.local/bin.
#
#   curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/Sanjeeth-Prakash/agentleash/master/scripts/install.sh | sh
#
# AGENTLEASH_VERSION=v0.1.0 picks a release; AGENTLEASH_DIR changes the folder.
set -eu

# Everything is inside main() and main runs on the last line, so a download that is cut off
# part-way can never run half of this script.
main() {
  repo="Sanjeeth-Prakash/agentleash"
  version="${AGENTLEASH_VERSION:-latest}"
  dir="${AGENTLEASH_DIR:-$HOME/.local/bin}"
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) target="x86_64-unknown-linux-gnu" ;;
    Darwin-arm64) target="aarch64-apple-darwin" ;;
    *) echo "No prebuilt AgentLeash for $(uname -s)-$(uname -m). Build it with: cargo install --git https://github.com/$repo" >&2; exit 1 ;;
  esac
  asset="agentleash-$target.tar.gz"
  if [ "$version" = "latest" ]; then base="https://github.com/$repo/releases/latest/download"; else base="https://github.com/$repo/releases/download/$version"; fi
  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
  echo "Downloading $asset ($version) ..."
  curl --proto '=https' --tlsv1.2 --proto-redir '=https' -fsSL "$base/$asset" -o "$tmp/$asset"
  curl --proto '=https' --tlsv1.2 --proto-redir '=https' -fsSL "$base/SHA256SUMS.txt" -o "$tmp/SHA256SUMS.txt"
  want="$(grep -E "[ *]$asset\$" "$tmp/SHA256SUMS.txt" | awk '{print $1}')"
  [ -n "$want" ] || { echo "No checksum listed for $asset" >&2; exit 1; }
  if command -v sha256sum >/dev/null 2>&1; then got="$(sha256sum "$tmp/$asset" | awk '{print $1}')"; else got="$(shasum -a 256 "$tmp/$asset" | awk '{print $1}')"; fi
  [ "$want" = "$got" ] || { echo "Checksum mismatch (expected $want, got $got). Nothing was installed." >&2; exit 1; }
  echo "Checksum OK."
  tar -xzf "$tmp/$asset" -C "$tmp"
  mkdir -p "$dir"
  install -m 755 "$tmp/agentleash" "$dir/agentleash"
  echo "Installed to $dir/agentleash"
  case ":$PATH:" in *":$dir:"*) ;; *) echo "Add $dir to your PATH to use it." ;; esac
  echo "Next: run  agentleash wrap  to put it in front of your AI client's MCP servers."
}

main "$@"
