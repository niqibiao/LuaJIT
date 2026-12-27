#!/usr/bin/env bash
# Build LuaJIT (arm64-v8a) for Android with static MCode VA pool and 16KB alignment.
# Recommended: Android NDK r27+ (NDK r23-r26 also support -Wl,-z,max-page-size=16384).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
SRC_DIR="$REPO_ROOT/src"

API_LEVEL="${API_LEVEL:-21}"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/build/android/arm64-v8a}"
BUILD_CLEAN="${BUILD_CLEAN:-1}"

detect_ndk() {
  local cand best="" best_ver=""
  for cand in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}" "${NDK_ROOT:-}"; do
    if [[ -n "$cand" && -d "$cand/toolchains/llvm/prebuilt" ]]; then
      echo "$cand"
      return 0
    fi
  done
  while IFS= read -r cand; do
    [[ -d "$cand/toolchains/llvm/prebuilt" ]] || continue
    local ver=""
    if [[ -f "$cand/source.properties" ]]; then
      ver="$(sed -n 's/^Pkg\.Revision[[:space:]]*=[[:space:]]*//p' "$cand/source.properties" | tr -d '\r')"
    fi
    if [[ -z "$best" ]] || [[ -n "$ver" && "$(printf '%s\n%s\n' "$best_ver" "$ver" | sort -V | tail -n1)" == "$ver" ]]; then
      best="$cand"
      best_ver="$ver"
    fi
  done < <(
    for glob in \
      "$HOME/Android/Sdk/ndk/"* \
      "/opt/android-ndk"* \
      "/mnt/c/Users/"*"/AppData/Local/Android/Sdk/ndk/"* \
      "/mnt/"?"/Unity/"*"/Editor/Data/PlaybackEngines/AndroidPlayer/NDK" \
      "/mnt/c/Program Files/Unity/Hub/Editor/"*"/Editor/Data/PlaybackEngines/AndroidPlayer/NDK"
    do
      [[ -e "$glob" ]] && printf '%s\n' "$glob"
    done
  )
  if [[ -n "$best" ]]; then
    echo "$best"
    return 0
  fi
  return 1
}

NDK_DIR="$(detect_ndk || true)"
if [[ -z "$NDK_DIR" ]]; then
  echo "ERROR: Android NDK not found. Set ANDROID_NDK_HOME." >&2
  exit 1
fi

HOST_TAG=""
EXE=""
for tag in linux-x86_64 darwin-arm64 darwin-x86_64 windows-x86_64; do
  if [[ -d "$NDK_DIR/toolchains/llvm/prebuilt/$tag/bin" ]]; then
    HOST_TAG="$tag"
    [[ "$tag" == "windows-x86_64" ]] && EXE=".exe"
    break
  fi
done
if [[ -z "$HOST_TAG" ]]; then
  echo "ERROR: No supported prebuilt toolchain under $NDK_DIR/toolchains/llvm/prebuilt" >&2
  exit 1
fi

TC_BIN="$NDK_DIR/toolchains/llvm/prebuilt/$HOST_TAG/bin"
CLANG="$TC_BIN/clang${EXE}"
AR_BIN="$TC_BIN/llvm-ar${EXE}"
STRIP_BIN="$TC_BIN/llvm-strip${EXE}"
READELF_BIN="$TC_BIN/llvm-readelf${EXE}"

if [[ ! -x "$CLANG" && ! -f "$CLANG" ]]; then
  echo "ERROR: Missing clang binary: $CLANG" >&2
  exit 1
fi

HOST_CC="${HOST_CC:-gcc}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 4)}"
TARGET_TRIPLE="aarch64-linux-android${API_LEVEL}"
PAGE_LDFLAGS="-Wl,-z,max-page-size=16384"

echo "NDK_DIR=$NDK_DIR"
echo "HOST_TAG=$HOST_TAG"
echo "TARGET_TRIPLE=$TARGET_TRIPLE"
echo "OUT_DIR=$OUT_DIR"

if [[ -f "$NDK_DIR/source.properties" ]]; then
  sed -n 's/^Pkg\.Revision[[:space:]]*=[[:space:]]*/NDK_REVISION=/p' "$NDK_DIR/source.properties" | tr -d '\r'
fi

if [[ "$BUILD_CLEAN" == "1" ]]; then
  make -C "$SRC_DIR" clean >/dev/null
fi

make -C "$SRC_DIR" -j"$JOBS" \
  BUILDMODE=mixed \
  TARGET_SYS=Linux \
  TARGET_SONAME=libluajit.so \
  HOST_CC="$HOST_CC" \
  CROSS="" \
  STATIC_CC="$CLANG --target=$TARGET_TRIPLE -fPIC" \
  DYNAMIC_CC="$CLANG --target=$TARGET_TRIPLE -fPIC" \
  TARGET_LD="$CLANG --target=$TARGET_TRIPLE" \
  TARGET_AR="$AR_BIN rcus" \
  TARGET_STRIP="$STRIP_BIN" \
  XCFLAGS="-DLUAJIT_NO_UNWIND" \
  TARGET_SHLDFLAGS="$PAGE_LDFLAGS" \
  TARGET_LDFLAGS="$PAGE_LDFLAGS" \
  libluajit.a libluajit.so

mkdir -p "$OUT_DIR"
cp -f "$SRC_DIR/libluajit.a" "$OUT_DIR/libluajit.a"
cp -f "$SRC_DIR/libluajit.so" "$OUT_DIR/libluajit.so"

echo "=== Built artifacts ==="
ls -lh "$OUT_DIR/libluajit.a" "$OUT_DIR/libluajit.so"
if [[ -f "$READELF_BIN" ]]; then
  READELF_TARGET="$OUT_DIR/libluajit.so"
  if [[ "$HOST_TAG" == "windows-x86_64" ]] && command -v wslpath >/dev/null 2>&1; then
    READELF_TARGET="$(wslpath -w "$READELF_TARGET")"
  fi
  echo "=== Program headers (LOAD Align) ==="
  "$READELF_BIN" -l "$READELF_TARGET" | grep -E "Type|LOAD" || true
  echo "=== Dynamic SONAME / INIT_ARRAY ==="
  "$READELF_BIN" -d "$READELF_TARGET" | grep -E "SONAME|INIT_ARRAY" || true
fi
