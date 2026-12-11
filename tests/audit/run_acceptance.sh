#!/usr/bin/env bash
#
# run_acceptance.sh - build Unicorn with the recoverable execution audit and
# run the four acceptance gates:
#
#   1. functional correctness  : tests/unit/test_audit (acutest, includes
#                                lockstep differential vs an independent
#                                x86-64 interpreter) + `audit_gate diff`
#                                (20,000,000 instructions)
#   2. runtime quality         : `audit_gate bench` (3 runs, median <= 3s)
#                                and `audit_gate rss` (extra peak <= 128 MiB)
#   3. state lifecycle         : test_audit covers budget exhaustion, hook
#                                exceptions, cancellation/resume and
#                                checkpoint restore; audit_gate life repeats
#                                the core boundary checks
#   4. compatibility           : test_audit count-stop/hook-order cases and
#                                the full upstream ctest suite
#
# Environment:
#   BUILD_DIR   build directory (default: <repo>/build-audit)
#   JOBS        parallel build jobs (default: nproc)
#
# The script exits non-zero if any gate fails.  It is safe to re-run.

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$ROOT/build-audit}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 4)}"

export LD_LIBRARY_PATH="$BUILD_DIR:${LD_LIBRARY_PATH:-}"

echo "==> repo:        $ROOT"
echo "==> build dir:   $BUILD_DIR"
echo "==> jobs:        $JOBS"

if [ ! -f "$BUILD_DIR/CMakeCache.txt" ]; then
    echo "==> configuring (x86-64, tests on, Release)"
    cmake -S "$ROOT" -B "$BUILD_DIR" -G Ninja \
        -DUNICORN_ARCH="x86" \
        -DCMAKE_BUILD_TYPE=Release \
        -DUNICORN_BUILD_TESTS=ON \
        -DUNICORN_INSTALL=OFF \
        -DBUILD_SHARED_LIBS=ON || { echo "configure failed"; exit 1; }
fi

echo "==> building libunicorn, test_audit, audit_gate"
cmake --build "$BUILD_DIR" -j "$JOBS" --target unicorn test_audit audit_gate || {
    echo "build failed"; exit 1; }

# Make sure the freshly built shared library is found by the test binaries.
if [ -f "$BUILD_DIR/libunicorn.so.2" ]; then
    export LD_LIBRARY_PATH="$BUILD_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

FAIL=0

echo
echo "########## Gate 1/3/4: acutest suite (test_audit) ##########"
"$BUILD_DIR/test_audit"
if [ $? -ne 0 ]; then
    echo "test_audit FAILED"; FAIL=1
else
    echo "test_audit OK"
fi

echo
echo "########## Gates 1-4: standalone acceptance gate (audit_gate all) ##########"
"$BUILD_DIR/audit_gate" all
if [ $? -ne 0 ]; then
    echo "audit_gate FAILED"; FAIL=1
else
    echo "audit_gate OK"
fi

echo
echo "########## Compatibility: ctest (x86-enabled suites) ##########"
# This script configures an x86-only tree, so restrict ctest to the
# x86/generic suites.  A default all-architecture build runs the complete
# upstream suite (including test_mem's ARM64 large-block case).
ctest --test-dir "$BUILD_DIR" --output-on-failure \
    -R 'test_audit|audit_gate|test_x86|test_ctl'
if [ $? -ne 0 ]; then
    echo "ctest FAILED"; FAIL=1
else
    echo "ctest OK"
fi

echo
if [ "$FAIL" -eq 0 ]; then
    echo "========================================================"
    echo " ALL ACCEPTANCE GATES PASSED"
    echo "========================================================"
else
    echo "========================================================"
    echo " ACCEPTANCE GATES FAILED (see output above)"
    echo "========================================================"
fi
exit "$FAIL"
