#!/usr/bin/env bash
set -euo pipefail

COREBOOT_COMMIT="ffc63addaa"
COREBOOT_URL="https://review.coreboot.org/coreboot.git"
EXPECTED_ROM_SIZE=8388608
EXPECTED_EC_SIG="a5a5a5a5a5a5a59485125a5aaa7f5555"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATCH_FILE="${SCRIPT_DIR}/patches/0001-mb-acer-sf314_52-add-board-port.patch"
DEFCONFIG_FILE="${SCRIPT_DIR}/patches/sf314_52_defconfig"

STOCK_BIOS=""
WORK_DIR=""
LOCAL_REPO=""
XGCC_DIR=""

usage() {
	cat <<USAGE
Usage: $0 <stock_bios.bin> [options]

Builds a complete 8 MiB coreboot + EDK2 + IT8987E EC image for the
Acer Swift 3 (SF314-52 / KBL-R i5-8250U / 8 GB Hynix DDR4) from a
stock 8 MiB BIOS dump.

Options:
  --work-dir <dir>   Build directory (default: ./build_sf314_52)
  --repo <url|path>  Coreboot git URL or local mirror (default: upstream)
  --xgcc <dir>       Reuse an existing coreboot util/crossgcc/xgcc directory
  -h, --help         Show this help
USAGE
}

while [[ $# -gt 0 ]]; do
	case "$1" in
		--work-dir) WORK_DIR="$2"; shift 2 ;;
		--repo)     LOCAL_REPO="$2"; shift 2 ;;
		--xgcc)     XGCC_DIR="$2"; shift 2 ;;
		-h|--help)  usage; exit 0 ;;
		-*)         echo "Unknown option: $1" >&2; usage; exit 1 ;;
		*)
			if [[ -z "$STOCK_BIOS" ]]; then
				STOCK_BIOS="$1"
				shift
			else
				echo "Unexpected argument: $1" >&2; usage; exit 1
			fi
			;;
	esac
done

if [[ -z "$STOCK_BIOS" ]]; then
	usage
	exit 1
fi

STOCK_BIOS="$(realpath "$STOCK_BIOS")"
WORK_DIR="$(realpath -m "${WORK_DIR:-$(pwd)/build_sf314_52}")"
[[ -n "$LOCAL_REPO" ]] && LOCAL_REPO="$(realpath -m "$LOCAL_REPO")"
[[ -n "$XGCC_DIR" ]] && XGCC_DIR="$(realpath "$XGCC_DIR")"

for cmd in git make python3 dd xxd sha256sum gcc g++ m4 flex bison patch; do
	if ! command -v "$cmd" >/dev/null 2>&1; then
		echo "Error: required tool '$cmd' not found in PATH." >&2
		exit 1
	fi
done

if [[ ! -f "$STOCK_BIOS" ]]; then
	echo "Error: stock BIOS file not found: $STOCK_BIOS" >&2
	exit 1
fi

ROM_SIZE="$(stat -c%s "$STOCK_BIOS")"
if [[ "$ROM_SIZE" -ne "$EXPECTED_ROM_SIZE" ]]; then
	echo "Error: expected ${EXPECTED_ROM_SIZE}-byte (8 MiB) dump, got ${ROM_SIZE} bytes." >&2
	exit 1
fi

EC_SIG="$(xxd -p -l 16 -s $((0x200040)) "$STOCK_BIOS")"
if [[ "$EC_SIG" != "$EXPECTED_EC_SIG" ]]; then
	echo "Error: IT8987E EC signature mismatch at 0x200040." >&2
	echo "  Expected: $EXPECTED_EC_SIG" >&2
	echo "  Got:      $EC_SIG" >&2
	exit 1
fi

echo "==> Validated 8 MiB stock BIOS and IT8987E EC signature."
mkdir -p "$WORK_DIR/blobs" "$WORK_DIR/out"

echo "==> Extracting IT8987E EC (128 KiB @ 0x200000)..."
dd if="$STOCK_BIOS" of="$WORK_DIR/blobs/ec_it8987e.bin" bs=1 skip=$((0x200000)) count=$((0x20000)) status=none

echo "==> Extracting KBL-R VBT from stock BIOS..."
python3 - "$STOCK_BIOS" "$WORK_DIR/blobs/vbt.bin" << 'PYEOF'
import lzma, struct, sys

rom_path, out_path = sys.argv[1], sys.argv[2]
data = open(rom_path, "rb").read()
candidates = []

def scan_buf(buf, label):
    pos = 0
    while True:
        idx = buf.find(b"$VBT", pos)
        if idx < 0:
            break
        pos = idx + 4
        if idx + 0x20 > len(buf):
            continue
        vbt_size = struct.unpack_from("<H", buf, idx + 0x18)[0]
        bdb_off = struct.unpack_from("<I", buf, idx + 0x1c)[0]
        if vbt_size < 0x100 or idx + vbt_size > len(buf):
            continue
        if bdb_off + 18 > vbt_size:
            continue
        if buf[idx + bdb_off : idx + bdb_off + 16] != b"BIOS_DATA_BLOCK ":
            continue
        bdb_ver = struct.unpack_from("<H", buf, idx + bdb_off + 16)[0]
        candidates.append((bdb_ver, vbt_size, label, buf[idx : idx + vbt_size]))

scan_buf(data, "raw")

pos = 0
while True:
    idx = data.find(b"\x5d\x00\x00", pos)
    if idx < 0:
        break
    pos = idx + 1
    if idx + 13 > len(data):
        continue
    dict_sz = struct.unpack_from("<I", data, idx + 1)[0]
    if dict_sz not in (1 << 20, 1 << 21, 1 << 22, 1 << 23, 1 << 24):
        continue
    try:
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
        out = dec.decompress(data[idx:], max_length=16 * 1024 * 1024)
        if len(out) > 4096:
            scan_buf(out, f"lzma@0x{idx:x}")
    except Exception:
        pass

if not candidates:
    sys.exit("Error: failed to locate any valid $VBT table in stock BIOS.")

candidates.sort(key=lambda c: (c[0], c[1]), reverse=True)
best = candidates[0]
print(f"    Selected VBT: bdb_ver={best[0]}, size={best[1]} bytes (source: {best[2]})")
if best[0] < 211:
    print("    Warning: expected KBL-R VBT (bdb_ver >= 211); display orientation may differ.")
open(out_path, "wb").write(best[3])
PYEOF

CB_DIR="$WORK_DIR/coreboot"
if [[ ! -d "$CB_DIR/.git" ]]; then
	echo "==> Cloning coreboot (${COREBOOT_COMMIT})..."
	if [[ -n "$LOCAL_REPO" ]]; then
		git clone "$LOCAL_REPO" "$CB_DIR"
	else
		git clone "$COREBOOT_URL" "$CB_DIR"
	fi
fi

cd "$CB_DIR"
git checkout -f "$COREBOOT_COMMIT"
git clean -fdx -e util/crossgcc/xgcc
git submodule update --init --checkout

echo "==> Applying Acer SF314-52 board patch..."
git apply "$PATCH_FILE"

echo "==> Building ifdtool and extracting IFD + ME regions..."
make -C util/ifdtool -j"$(nproc)"
(
	cd "$WORK_DIR/blobs"
	"$CB_DIR/util/ifdtool/ifdtool" -x "$STOCK_BIOS" >/dev/null
)
IFD_BIN="$WORK_DIR/blobs/flashregion_0_flashdescriptor.bin"
ME_BIN="$WORK_DIR/blobs/flashregion_2_intel_me.bin"
if [[ ! -f "$IFD_BIN" || ! -f "$ME_BIN" ]]; then
	echo "Error: ifdtool failed to extract descriptor/ME regions." >&2
	exit 1
fi

if [[ -n "$XGCC_DIR" ]]; then
	echo "==> Linking existing crossgcc toolchain from $XGCC_DIR..."
	mkdir -p "$CB_DIR/util/crossgcc"
	rm -rf "$CB_DIR/util/crossgcc/xgcc"
	ln -s "$XGCC_DIR" "$CB_DIR/util/crossgcc/xgcc"
elif [[ ! -x "$CB_DIR/util/crossgcc/xgcc/bin/i386-elf-gcc" ]]; then
	echo "==> Building coreboot crossgcc-i386 toolchain (first run only, ~10-15 min)..."
	make crossgcc-i386 CPUS="$(nproc)"
fi

echo "==> Configuring coreboot..."
cp "$DEFCONFIG_FILE" .config
cat >> .config <<CFG
CONFIG_IFD_BIN_PATH="${IFD_BIN}"
CONFIG_ME_BIN_PATH="${ME_BIN}"
CONFIG_INTEL_GMA_VBT_FILE="${WORK_DIR}/blobs/vbt.bin"
CFG
make olddefconfig

echo "==> Building coreboot + EDK2 payload..."
make -j"$(nproc)"

OUT_ROM="$WORK_DIR/out/coreboot_sf314_52.rom"
cp build/coreboot.rom "$OUT_ROM"
dd if="$WORK_DIR/blobs/ec_it8987e.bin" of="$OUT_ROM" bs=1 seek=$((0x200000)) conv=notrunc status=none

FINAL_SIZE="$(stat -c%s "$OUT_ROM")"
FINAL_SIG="$(xxd -p -l 16 -s $((0x200040)) "$OUT_ROM")"
if [[ "$FINAL_SIZE" -ne "$EXPECTED_ROM_SIZE" || "$FINAL_SIG" != "$EXPECTED_EC_SIG" ]]; then
	echo "Error: final ROM sanity check failed (size=$FINAL_SIZE, ec_sig=$FINAL_SIG)." >&2
	exit 1
fi

(cd "$WORK_DIR/out" && sha256sum coreboot_sf314_52.rom > SHA256SUMS)
echo "==> Build complete!"
echo "    Output ROM: $OUT_ROM"
cat "$WORK_DIR/out/SHA256SUMS"
