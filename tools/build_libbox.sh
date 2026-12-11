#!/usr/bin/env bash
# Build libbox.aar from the official sing-box source tag, instead of waiting
# for singbox-android/libbox to publish a prebuilt AAR (it lagged two stable
# versions behind in Dec 2026). Uses sing-box's own build_libbox tool, its
# build tags and its gomobile fork, so the core matches the official build;
# only the ABIs F ships (arm64 + armv7) are compiled.
#
# Usage: build_libbox.sh <core-version>   e.g. build_libbox.sh 1.14.9
# Needs: Go (sing-box go.mod version), OpenJDK 17, Android SDK + NDK
# (28.0.13004108 preferred by upstream's FindSDK) under $ANDROID_HOME.
# Writes app/libs/libbox.aar and libbox_sha256 to $GITHUB_OUTPUT.
set -euo pipefail

core=${1:?usage: build_libbox.sh <core-version>}
workspace=${GITHUB_WORKSPACE:-$PWD}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Download steps get bounded retries with growing waits; a transient 5xx
# from GitHub or the Go module proxy must not kill the whole release.
retry() {
  local attempt
  for attempt in 1 2 3 4 5; do
    if "$@"; then
      return 0
    fi
    if [ "$attempt" -lt 5 ]; then
      echo "attempt $attempt failed ($*); retrying in $((attempt * 10))s" >&2
      sleep $((attempt * 10))
    fi
  done
  return 1
}

# AGP 会挑 $ANDROID_HOME/ndk 下版本最高的目录当 NDK；setup-android 装
# ndk;28.0.13004108 时若只留下一个没有 source.properties 的空壳目录，
# stripReleaseDebugSymbols 会直接失败（2026-12-11 run #83 实测：libbox
# 编译本身成功，死在这一步）。先清掉这种空壳，FindSDK 和 AGP 就都会用
# 完整安装的 NDK（上游的固定版本装好了就用它，没装好就用 runner 预装的）。
if [ -n "${ANDROID_HOME:-}" ] && [ -d "$ANDROID_HOME/ndk" ]; then
  for ndk_dir in "$ANDROID_HOME"/ndk/*/; do
    [ -d "$ndk_dir" ] || continue
    if [ -f "$ndk_dir/source.properties" ]; then
      echo "NDK OK: $ndk_dir"
    else
      echo "Removing incomplete NDK stub: $ndk_dir"
      rm -rf "$ndk_dir"
    fi
  done
fi
echo "ANDROID_HOME=${ANDROID_HOME:-} ANDROID_NDK_HOME=${ANDROID_NDK_HOME:-}"
# 留个证据：AGP 曾报这个目录没有 source.properties（文件其实在），
# 把内容打进日志，下次再出问题能直接看它到底写了什么。
if [ -f "${ANDROID_HOME:-}/ndk/28.0.13004108/source.properties" ]; then
  echo "--- ndk/28.0.13004108/source.properties ---"
  cat "$ANDROID_HOME/ndk/28.0.13004108/source.properties"
  echo "--- end source.properties ---"
fi

retry git clone --depth 1 --branch "v$core" \
  https://github.com/SagerNet/sing-box "$work/sing-box"
cd "$work/sing-box"

# SagerNet's gomobile fork, version pinned by sing-box's Makefile
# (lib_android target). build_libbox requires gobind in $GOPATH/bin.
export PATH="$HOME/go/bin:$PATH"
retry go install github.com/sagernet/gomobile/cmd/gomobile@v0.1.13
retry go install github.com/sagernet/gomobile/cmd/gobind@v0.1.13

# Also builds libbox-legacy.aar (API 21); F's minSdk is 26, so it is
# discarded. The version string comes from `git describe --tags` in the
# clone, i.e. exactly the official tag.
go run ./cmd/internal/build_libbox -target android -platform android/arm64,android/arm

mkdir -p "$workspace/app/libs"
cp libbox.aar "$workspace/app/libs/libbox.aar"
sha=$(sha256sum "$workspace/app/libs/libbox.aar" | cut -d' ' -f1)
echo "Built libbox $core from official source: $(stat -c%s "$workspace/app/libs/libbox.aar") bytes, SHA-256 $sha"
unzip -l "$workspace/app/libs/libbox.aar" | grep -E 'jni/[^/]+/libbox\.so' || true
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "libbox_sha256=$sha" >> "$GITHUB_OUTPUT"
fi
