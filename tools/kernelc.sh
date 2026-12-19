#!/usr/bin/env bash
# KERNELC - Kernel Build & Compile Manager
# Build logging, warning inventory, status tracking, and log archiving.

set -o pipefail

CALLER_DIR="$(pwd -P)"
export TMPDIR="${TMPDIR:-/tmp}"

MAKE_ARGS=(
    -j1
    O=out
    ARCH=arm64
    CC=clang-13
    LD=ld.lld-13
    AR=llvm-ar-13
    NM=llvm-nm-13
    OBJCOPY=llvm-objcopy-13
    OBJDUMP=llvm-objdump-13
    STRIP=llvm-strip-13
    DTC=/usr/bin/dtc
    LLVM=1
    LLVM_IAS=1
    CROSS_COMPILE=aarch64-linux-gnu-
    CROSS_COMPILE_ARM32=arm-linux-gnueabihf-
)

KERNEL_DIR=""
BUILD_LOG="${BUILD_LOG:-}"
COMPILER_LOG="${COMPILER_LOG:-}"
STATE_DIR=""
LOCK_DIR=""
RUN_STATUS_FILE=""
RUN_TARGET_FILE=""
RUN_EXIT_FILE=""

is_kernel_root() {
    local dir="$1"
    [[ -d "$dir" && -f "$dir/Makefile" && -d "$dir/arch" &&
       -d "$dir/drivers" && -d "$dir/include" && -d "$dir/scripts" ]]
}

resolve_paths() {
    local mode="${1:-build}"
    local candidate configured_log

    if [[ "$mode" == "compile" ]]; then
        configured_log="${COMPILER_LOG:-}"
    else
        configured_log="${BUILD_LOG:-}"
    fi

    if [[ -n "${KERNEL_DIR:-}" ]]; then
        candidate="$KERNEL_DIR"
        [[ "$candidate" == /* ]] || candidate="$CALLER_DIR/$candidate"
        if ! is_kernel_root "$candidate"; then
            echo "[ERROR] Invalid KERNEL_DIR: $candidate" >&2
            return 1
        fi
        KERNEL_DIR="$(cd "$candidate" && pwd -P)"
    else
        candidate="$CALLER_DIR"
        while :; do
            if is_kernel_root "$candidate"; then
                KERNEL_DIR="$(cd "$candidate" && pwd -P)"
                break
            fi
            [[ "$candidate" == "/" ]] && break
            candidate="$(dirname "$candidate")"
        done

        # Backward-compatible fallback.
        if [[ -z "${KERNEL_DIR:-}" ]] &&
           is_kernel_root "/root/kernel-source/cactus"; then
            KERNEL_DIR="/root/kernel-source/cactus"
        fi

        if [[ -z "${KERNEL_DIR:-}" ]]; then
            echo "[ERROR] Kernel source root not detected." >&2
            echo "[HINT] Run inside the kernel tree or set KERNEL_DIR=/path/to/kernel." >&2
            return 1
        fi
    fi

    if [[ -n "$configured_log" ]]; then
        if [[ "$configured_log" == /* ]]; then
            configured_log="$configured_log"
        else
            configured_log="$CALLER_DIR/$configured_log"
        fi
    elif [[ "$mode" == "compile" ]]; then
        configured_log="$(dirname "$KERNEL_DIR")/compiler.log"
    else
        configured_log="$(dirname "$KERNEL_DIR")/build.log"
    fi

    if [[ "$mode" == "compile" ]]; then
        COMPILER_LOG="$configured_log"
    else
        BUILD_LOG="$configured_log"
    fi

    BUILD_LOG="$configured_log"
    STATE_DIR="${BUILD_LOG}.kernelc-state"
    LOCK_DIR="${STATE_DIR}/lock"
    RUN_STATUS_FILE="${STATE_DIR}/status"
    RUN_TARGET_FILE="${STATE_DIR}/target"
    RUN_EXIT_FILE="${STATE_DIR}/exit-code"
}

count_warnings() {
    local log="$1"
    grep -cE 'warning:' "$log" 2>/dev/null || true
}

count_errors() {
    local log="$1"
    grep -cE '(^|[[:space:]])(fatal )?error:|undefined reference|No rule to make target|Error [0-9]+' \
        "$log" 2>/dev/null || true
}

show_warning_inventory() {
    local log="$1"
    local tmp_file
    tmp_file="$(mktemp)" || return 1

    echo "===== WARNING INVENTORY (DEDUPLICATED) ====="
    if grep -E 'warning:' "$log" 2>/dev/null |
        sed -E 's/^[0-9]+://' |
        awk '
            {
                line=$0
                if (!seen[line]++) print line
            }
        ' > "$tmp_file"; then
        if [[ -s "$tmp_file" ]]; then
            nl -ba "$tmp_file"
        else
            echo "NONE"
        fi
    else
        echo "NONE"
    fi

    echo
    echo "===== WARNING COUNT ====="
    printf 'Raw warning lines: %s\n' "$(count_warnings "$log")"
    printf 'Unique warning messages: %s\n' "$(wc -l < "$tmp_file" | tr -d ' ')"

    rm -f -- "$tmp_file"
}

check_log() {
    local mode="${1:-build}"
    local log_file log_label stats_label warnings errors status exit_code
    local state_dir lock_dir run_status_file run_exit_file tmp_file

    case "$mode" in
        build)
            resolve_paths build || return 1
            log_file="$BUILD_LOG"
            log_label="BUILD"
            stats_label="BUILD"
            ;;
        compile)
            resolve_paths compile || return 1
            log_file="$COMPILER_LOG"
            log_label="COMPILE"
            stats_label="COMPILE"
            ;;
        *)
            echo "[ERROR] Invalid log type: $mode" >&2
            echo "Usage: kernelc -l [build|compile]" >&2
            return 1
            ;;
    esac

    state_dir="${log_file}.kernelc-state"
    lock_dir="${state_dir}/lock"
    run_status_file="${state_dir}/status"
    run_exit_file="${state_dir}/exit-code"

    echo "========== ${log_label} LOG =========="
    echo "$log_file"
    echo

    if [[ ! -f "$log_file" ]]; then
        echo "[ERROR] Log file not found: $log_file"
        echo
        echo "======= ${log_label} LOG ERROR ======="
        echo "LOG NOT FOUND"
        echo
        echo "====== ${log_label} LOG WARNING ======"
        echo "LOG NOT FOUND"
        echo
        echo "========= WARNING COUNT ========="
        echo "Raw warning lines: 0"
        echo "Unique warning messages: 0"
        echo
        echo "===== TOTAL ERROR & WARNING ====="
        echo "ERROR: 0"
        echo "WARNING: 0"
        echo
        echo "========= ${stats_label} STATS ========="
        echo "NO LOG"
        return 1
    fi

    warnings="$(count_warnings "$log_file")"
    errors="$(count_errors "$log_file")"

    echo "======= ${log_label} LOG ERROR ======="
    grep -nE '(^|[[:space:]])(fatal )?error:|undefined reference|No rule to make target|Error [0-9]+' \
        "$log_file" || echo "NONE"
    echo

    echo "====== ${log_label} LOG WARNING ======"
    grep -nE 'warning:' "$log_file" || echo "NONE"
    echo

    tmp_file="$(mktemp)" || return 1
    grep -E 'warning:' "$log_file" 2>/dev/null |
        sed -E 's/^[0-9]+://' |
        awk '!seen[$0]++' > "$tmp_file"

    echo "========= WARNING COUNT ========="
    printf 'Raw warning lines: %s\n' "$warnings"
    printf 'Unique warning messages: %s\n' "$(wc -l < "$tmp_file" | tr -d ' ')"
    rm -f -- "$tmp_file"
    echo

    echo "===== TOTAL ERROR & WARNING ====="
    printf 'ERROR: %s\n' "$errors"
    printf 'WARNING: %s\n' "$warnings"
    echo

    echo "========= ${stats_label} STATS ========="
    if [[ -d "$lock_dir" ]]; then
        local pid=""
        [[ -f "$lock_dir/pid" ]] && read -r pid < "$lock_dir/pid"
        if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
            echo "RUNNING (PID $pid)"
            return 0
        fi
        echo "STALE LOCK (build process not detected)"
        return 2
    fi

    status=""
    exit_code=""
    [[ -f "$run_status_file" ]] && read -r status < "$run_status_file"
    [[ -f "$run_exit_file" ]] && read -r exit_code < "$run_exit_file"

    if [[ "$status" == "FAILED" || "$errors" -gt 0 ]]; then
        echo "FAILED"
    elif [[ "$status" == "COMPLETE" && "$exit_code" == "0" ]]; then
        if [[ "$warnings" -gt 0 ]]; then
            echo "PASS WITH WARNINGS"
        else
            echo "PASS - ZERO WARNINGS"
        fi
    else
        echo "INCOMPLETE / NO VERIFIED ${stats_label} RECORD"
    fi
}
cleanup_lock() {
    [[ -n "${LOCK_DIR:-}" && -d "$LOCK_DIR" ]] && rm -rf -- "$LOCK_DIR"
}

build_kernel() {
    local targets=("$@")
    local status target_label

    ((${#targets[@]})) || targets=(Image)
    target_label="${targets[*]}"

    resolve_paths || return 1
    mkdir -p "$(dirname "$BUILD_LOG")" "$STATE_DIR" || return 1
    cd "$KERNEL_DIR" || return 1

    if ! mkdir "$LOCK_DIR" 2>/dev/null; then
        echo "[ERROR] A kernelc build lock already exists: $LOCK_DIR" >&2
        if [[ -f "$LOCK_DIR/pid" ]]; then
            echo "[INFO] Lock PID: $(cat "$LOCK_DIR/pid")" >&2
        fi
        return 1
    fi

    echo "$$" > "$LOCK_DIR/pid"
    printf '%s\n' "$target_label" > "$RUN_TARGET_FILE"
    printf '%s\n' "RUNNING" > "$RUN_STATUS_FILE"
    rm -f -- "$RUN_EXIT_FILE"
    trap cleanup_lock EXIT INT TERM HUP

    echo "=========================================="
    echo "[KERNELC] BUILD START"
    echo "[KERNEL] $KERNEL_DIR"
    echo "[TARGET] $target_label"
    echo "[LOG] $BUILD_LOG"
    echo "=========================================="

    make "${MAKE_ARGS[@]}" "${targets[@]}" > "$BUILD_LOG" 2>&1
    status=$?

    printf '%s\n' "$status" > "$RUN_EXIT_FILE"
    if [[ "$status" -eq 0 ]]; then
        printf '%s\n' "COMPLETE" > "$RUN_STATUS_FILE"
    else
        printf '%s\n' "FAILED" > "$RUN_STATUS_FILE"
    fi

    cleanup_lock
    trap - EXIT INT TERM HUP

    echo
    echo "===== BUILD RESULT ====="
    if [[ "$status" -eq 0 ]]; then
        echo "[BUILD] MAKE EXIT: SUCCESS"
    else
        echo "[BUILD] MAKE EXIT: FAILED ($status)"
    fi

    echo
    check_log
    return "$status"
}

compile_target() {
    local targets=("$@")
    local status target_label log_file

    resolve_paths compile || return 1
    log_file="$COMPILER_LOG"
    target_label="${targets[*]}"

    mkdir -p "$(dirname "$log_file")" "$STATE_DIR" || return 1
    cd "$KERNEL_DIR" || return 1

    if ! mkdir "$LOCK_DIR" 2>/dev/null; then
        echo "[ERROR] A kernelc compile lock already exists: $LOCK_DIR" >&2
        if [[ -f "$LOCK_DIR/pid" ]]; then
            echo "[INFO] Lock PID: $(cat "$LOCK_DIR/pid")" >&2
        fi
        return 1
    fi

    echo "$$" > "$LOCK_DIR/pid"
    printf '%s\n' "$target_label" > "$RUN_TARGET_FILE"
    printf '%s\n' "RUNNING" > "$RUN_STATUS_FILE"
    rm -f -- "$RUN_EXIT_FILE"
    trap cleanup_lock EXIT INT TERM HUP

    echo "=========================================="
    echo "[KERNELC] COMPILE START"
    echo "[KERNEL] $KERNEL_DIR"
    echo "[TARGET] $target_label"
    echo "[LOG] $log_file"
    echo "=========================================="

    # Compile uses a single rolling log; unlike build.log, it is not archived.
    : > "$log_file" || {
        echo "[ERROR] Cannot write compiler log: $log_file" >&2
        printf '%s\n' "FAILED" > "$RUN_STATUS_FILE"
        printf '%s\n' "1" > "$RUN_EXIT_FILE"
        cleanup_lock
        trap - EXIT INT TERM HUP
        return 1
    }

    make "${MAKE_ARGS[@]}" "${targets[@]}" > "$log_file" 2>&1
    status=$?

    printf '%s\n' "$status" > "$RUN_EXIT_FILE"
    if [[ "$status" -eq 0 ]]; then
        printf '%s\n' "COMPLETE" > "$RUN_STATUS_FILE"
    else
        printf '%s\n' "FAILED" > "$RUN_STATUS_FILE"
    fi

    cleanup_lock
    trap - EXIT INT TERM HUP

    echo
    echo "===== COMPILE RESULT ====="
    if [[ "$status" -eq 0 ]]; then
        echo "[COMPILE] MAKE EXIT: SUCCESS"
    else
        echo "[COMPILE] MAKE EXIT: FAILED ($status)"
    fi

    local warnings errors
    warnings="$(count_warnings "$log_file")"
    errors="$(count_errors "$log_file")"
    printf '[WARNINGS] %s\n' "$warnings"
    printf '[ERRORS] %s\n' "$errors"
    printf '[LOG] %s\n' "$log_file"

    if [[ "$status" -ne 0 ]]; then
        echo
        echo "===== ERROR SUMMARY ====="
        grep -nE '(^|[[:space:]])(fatal )?error:|undefined reference|No rule to make target|Error [0-9]+' \
            "$log_file" | tail -n 20 || echo "No recognized error lines; inspect compiler.log."
    fi

    return "$status"
}


generate_config() {
    if [[ $# -ne 1 ]]; then
        echo "[ERROR] Exactly one config target is required." >&2
        echo "Usage: kernelc -g <config>" >&2
        echo "Example: kernelc -g certus_defconfig" >&2
        return 1
    fi

    local config="$1"

    if [[ "$config" == -* ]]; then
        echo "[ERROR] Invalid config target: $config" >&2
        return 1
    fi

    resolve_paths || return 1
    cd "$KERNEL_DIR" || return 1

    echo "=========================================="
    echo "[KERNELC] CONFIG GENERATION START"
    echo "[KERNEL] $KERNEL_DIR"
    echo "[CONFIG] $config"
    echo "=========================================="

    make "${MAKE_ARGS[@]}" "$config"
    local status=$?

    echo
    echo "===== CONFIG GENERATION RESULT ====="
    if [[ "$status" -eq 0 ]]; then
        echo "[CONFIG] MAKE EXIT: SUCCESS"
    else
        echo "[CONFIG] MAKE EXIT: FAILED ($status)"
    fi

    return "$status"
}

show_help() {
    cat <<'EOF'

KERNELC - Kernel Build & Compile Manager

USAGE:
  kernelc -g <config>
  kernelc -gen <config>
  kernelc --generate <config>
  kernelc -b [target ...]
  kernelc --build [target ...]
  kernelc -c <path-or-target> [...]
  kernelc --compile <path-or-target> [...]
  kernelc -l
  kernelc -l build
  kernelc -l compile
  kernelc --log
  kernelc -h

PATH CONFIGURATION:
  Auto-detect kernel root from current directory or parent directories.
  Override: KERNEL_DIR=/absolute/path/to/kernel kernelc --build
  Override build log:   BUILD_LOG=/path/build.log kernelc --build
  Override compile log: COMPILER_LOG=/path/compiler.log kernelc --compile

COMMANDS:
  -g, -gen, --generate  Generate kernel .config from a defconfig target.
  -b, --build       Build target(s); default target is Image.
  -c, --compile     Compile make target(s); output is saved to compiler.log.
  -l, --log         Inspect build or compile log (default: build).
  -h, --help        Show this help.

EXAMPLES:
  kernelc -g certus_defconfig
  kernelc -gen certus_defconfig
  kernelc --generate certus_defconfig
  kernelc -b
  kernelc --build Image dtbs
  BUILD_LOG=build-clean.log kernelc --build Image dtbs
  kernelc -c drivers/net/ppp/
  COMPILER_LOG=compiler-debug.log kernelc --compile drivers/misc/mediatek/ged/
  kernelc -c drivers/misc/mediatek/ged/
  kernelc -c kernel/sched/rt.o kernel/sched/debug_aee.o
  kernelc -l
  kernelc -l build
  kernelc -l compile

BUILD STATUS:
  RUNNING             A kernelc build process owns the lock.
  PASS - ZERO WARNINGS Make exited successfully and no warning lines exist.
  PASS WITH WARNINGS  Make exited successfully but warnings remain.
  FAILED              Make failed or compiler/linker errors were detected.
  INCOMPLETE          No verified completion record exists.

NOTES:
  - DTC is explicitly set to /usr/bin/dtc.
  - Warnings are reported and deduplicated; source files are never auto-patched.
  - Build and compile logs are overwritten on each run; no log archives are created.
  - Compile output is suppressed from the terminal; only a concise result is shown.
  - Do not delete a stale lock until you have verified no build is running.

EOF
}

case "${1:-}" in
    -g|-gen|--generate)
        shift
        generate_config "$@"
        ;;
    -b|--build)
        shift
        build_kernel "$@"
        ;;
    -c|--compile)
        shift
        if [[ $# -eq 0 ]]; then
            echo "[ERROR] Compile target required." >&2
            echo "Usage: kernelc -c <path-or-target> [...]" >&2
            exit 1
        fi
        compile_target "$@"
        ;;
    -l|--log)
        shift
        if [[ $# -gt 1 ]]; then
            echo "[ERROR] Too many arguments for log command." >&2
            echo "Usage: kernelc -l [build|compile]" >&2
            exit 1
        fi
        check_log "${1:-build}"
        ;;
    -h|--help|"")
        show_help
        ;;
    *)
        echo "[ERROR] Unknown command: $1" >&2
        echo "Run: kernelc -h" >&2
        exit 1
        ;;
esac
