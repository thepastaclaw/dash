#!/usr/bin/env bash
# Copyright (c) 2021-2025 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# This script is executed inside the builder image

export LC_ALL=C.UTF-8

set -e

source ./ci/dash/matrix.sh

if [ "$RUN_UNIT_TESTS" != "true" ]; then
  echo "Skipping unit tests"
  exit 0
fi

echo "System info: $(uname --kernel-name --kernel-release)"

export BOOST_TEST_RANDOM="${BOOST_TEST_RANDOM:-1}"
if [ -z "$NO_DEPENDS" ]; then
  export LD_LIBRARY_PATH="$DEPENDS_DIR/$HOST/lib"
fi

export WINEDEBUG=fixme-all
export BOOST_TEST_LOG_LEVEL=test_suite

cd "build-ci/dashcore-$BUILD_TARGET"

export WINEPREFIX="/tmp/wine"
mkdir -p "$WINEPREFIX"

if [ "$DIRECT_WINE_EXEC_TESTS" = "true" ]; then
  # Inside Docker, binfmt isn't working so we can't trust in make invoking windows binaries correctly
  wine ./src/test/test_dash.exe  # Intentionally run sequentially here, to catch test case failures caused by dirty global state from prior test cases.
else
  QT_QPA_PLATFORM=minimal ctest "$MAKEJOBS" --output-on-failure
fi
