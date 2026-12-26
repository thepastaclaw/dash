# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

if(TARGET bitcoin-util AND TARGET bitcoin-tx)
  add_test(NAME util_test_runner
    COMMAND Python3::Interpreter ${PROJECT_BINARY_DIR}/test/util/test_runner.py
  )
  set_tests_properties(util_test_runner PROPERTIES
    ENVIRONMENT "DASHUTIL=$<TARGET_FILE:bitcoin-util>;DASHTX=$<TARGET_FILE:bitcoin-tx>"
    DISABLED $<NOT:$<TARGET_EXISTS:Python3::Interpreter>>
  )
endif()

add_test(NAME util_rpcauth_test
  COMMAND Python3::Interpreter ${PROJECT_BINARY_DIR}/test/util/rpcauth-test.py
)
set_tests_properties(util_rpcauth_test PROPERTIES
  DISABLED $<NOT:$<TARGET_EXISTS:Python3::Interpreter>>
)
