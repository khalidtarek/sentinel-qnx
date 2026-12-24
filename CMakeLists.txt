cmake_minimum_required(VERSION 3.16)
project(sentinel_qnx C)
# CMake 4 does not always set QNX for CMAKE_SYSTEM_NAME=QNX; use our own flag
if(CMAKE_SYSTEM_NAME STREQUAL "QNX")
  set(SQ_QNX ON)
else()
  set(SQ_QNX OFF)
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
add_compile_options(-Wall -Wextra -Wno-unused-parameter)
if(NOT SQ_QNX)
  add_compile_definitions(_GNU_SOURCE)
endif()

# ---------------------------------------------------------------------------
# OpenSSL 3.5.x (needed for ML-DSA-65 / ML-KEM-768).
#   Host:  qnx-reuse/openssl/build-host-openssl.sh installs to /opt/openssl-3.5
#   QNX:   qnx-reuse/openssl/build-qnx-openssl-wsl.sh <arch> (official OpenSSL, version in qnx-reuse/openssl/VERSION)
# We link libcrypto STATICALLY so our binaries never pick up the system
# OpenSSL 3.0 that ships with SDP 8.0.
# ---------------------------------------------------------------------------
file(STRINGS "${CMAKE_SOURCE_DIR}/qnx-reuse/openssl/VERSION" SQ_OPENSSL_PIN LIMIT_COUNT 1)
if(NOT SQ_OPENSSL_ROOT)
  if(SQ_QNX)
    set(SQ_OPENSSL_ROOT "$ENV{QNX_TARGET}/usr/local")
  else()     # qnx-reuse/openssl/build-host-openssl.sh: /opt by default, or PREFIX under $HOME (no sudo). The pinned version wins.
    set(SQ_OPENSSL_ROOT "/opt/openssl-3.5")
    foreach(d "/opt/openssl-3.5" "$ENV{HOME}/openssl-${SQ_OPENSSL_PIN}" "$ENV{HOME}/openssl-3.5")
      if(EXISTS "${d}/include/openssl/opensslv.h")
        file(STRINGS "${d}/include/openssl/opensslv.h" v REGEX "define OPENSSL_VERSION_STR")
        if(v MATCHES "\"${SQ_OPENSSL_PIN}\"")
          set(SQ_OPENSSL_ROOT "${d}")
          break()
        endif()
      endif()
    endforeach()
  endif()
endif()
if(SQ_QNX AND NOT EXISTS "${SQ_OPENSSL_ROOT}/lib/libcrypto.a")
  # qnx-ports layout: shared headers, per-arch libs
  set(SQ_OPENSSL_INC "${SQ_OPENSSL_ROOT}/include")
  set(SQ_OPENSSL_LIBDIR "$ENV{QNX_TARGET}/${SQ_QNX_ARCH}/usr/local/lib")
else()
  # host, or a per-arch QNX prefix (<root>/include + <root>/lib, see original/workflows/build-qnx.sh)
  set(SQ_OPENSSL_INC "${SQ_OPENSSL_ROOT}/include")
  set(SQ_OPENSSL_LIBDIR "${SQ_OPENSSL_ROOT}/lib")
endif()
if(NOT EXISTS "${SQ_OPENSSL_INC}/openssl/opensslv.h")
  message(FATAL_ERROR "OpenSSL 3.5 headers not found in ${SQ_OPENSSL_INC}. Run qnx-reuse/openssl/build-host-openssl.sh (host) or qnx-reuse/openssl/build-qnx-openssl-wsl.sh (QNX).")
endif()
# never link a library the repository does not name: a stale or newer build would go untested into an image
file(STRINGS "${SQ_OPENSSL_INC}/openssl/opensslv.h" SQ_OPENSSL_HAVE REGEX "define OPENSSL_VERSION_STR")
if(NOT SQ_OPENSSL_HAVE MATCHES "\"${SQ_OPENSSL_PIN}\"")
  message(FATAL_ERROR "OpenSSL in ${SQ_OPENSSL_INC} is not ${SQ_OPENSSL_PIN} (qnx-reuse/openssl/VERSION): rebuild it with qnx-reuse/openssl/build-host-openssl.sh or qnx-reuse/openssl/build-qnx-openssl-wsl.sh")
endif()
add_library(sq_libcrypto STATIC IMPORTED)
set_target_properties(sq_libcrypto PROPERTIES
  IMPORTED_LOCATION "${SQ_OPENSSL_LIBDIR}/libcrypto.a"
  INTERFACE_INCLUDE_DIRECTORIES "${SQ_OPENSSL_INC}")
if(SQ_QNX)
  # hardening (QNX System Security Guide, developer checklist): canaries and fortified functions; PIE and RELRO are on
  add_compile_options(-fstack-protector-strong -D_FORTIFY_SOURCE=2)
  set(SQ_SYS_LIBS socket)          # sockets live in libsocket on QNX
else()
  set(SQ_SYS_LIBS pthread dl)
endif()

include_directories(${CMAKE_SOURCE_DIR}/original/apps/common ${CMAKE_SOURCE_DIR}/original/apps/crypto
                    ${CMAKE_SOURCE_DIR}/original/apps/hsmd ${CMAKE_SOURCE_DIR}/original/apps/sentinel ${CMAKE_SOURCE_DIR}/original/apps/gate
                    ${CMAKE_SOURCE_DIR}/original/apps/pfban ${CMAKE_SOURCE_DIR}/original/apps/memwatch ${CMAKE_SOURCE_DIR}/original/apps/dashboard ${CMAKE_SOURCE_DIR}/original/apps/integrity ${CMAKE_SOURCE_DIR}/original/apps/collector ${CMAKE_SOURCE_DIR}/original/apps/detect ${CMAKE_SOURCE_DIR}/original/apps/modeld
                    ${CMAKE_SOURCE_DIR}/original/apps/otad ${CMAKE_SOURCE_DIR}/original/apps/uplink ${CMAKE_SOURCE_DIR}/original/apps/advisor
                    ${CMAKE_SOURCE_DIR}/third_party/cjson)

# --- libraries --------------------------------------------------------------
add_library(sq_detect_core STATIC original/apps/detect/eventq.c original/apps/detect/drain.c original/apps/detect/iforest.c)
target_link_libraries(sq_detect_core PUBLIC sq_common m)
add_library(sq_common STATIC original/apps/common/log.c original/apps/common/util.c original/apps/common/state.c original/apps/common/attack.c
            third_party/cjson/cJSON.c)
target_link_libraries(sq_common PUBLIC ${SQ_SYS_LIBS} m)
if(SQ_QNX)
  target_link_libraries(sq_common PUBLIC slog2)
endif()

add_library(sq_crypto STATIC original/apps/crypto/sq_crypto.c original/apps/crypto/sq_keys.c)
target_link_libraries(sq_crypto PUBLIC sq_libcrypto sq_common)

add_library(sq_hsmclient STATIC original/apps/hsmd/hsm_client.c)
target_link_libraries(sq_hsmclient PUBLIC sq_crypto)

add_library(sq_sentinel_core STATIC original/apps/sentinel/someip.c original/apps/sentinel/rules.c)
target_link_libraries(sq_sentinel_core PUBLIC sq_common)

add_library(sq_gate_core STATIC original/apps/gate/gate_core.c original/apps/gate/audit.c)
target_link_libraries(sq_gate_core PUBLIC sq_common sq_crypto)

add_library(sq_pfban_core STATIC original/apps/pfban/pfban_core.c original/apps/pfban/lognovelty.c)
target_link_libraries(sq_pfban_core PUBLIC sq_common)

add_library(sq_memwatch_core STATIC original/apps/memwatch/memwatch_core.c original/apps/memwatch/procmem.c)
target_link_libraries(sq_memwatch_core PUBLIC sq_common)

add_library(sq_intcheck_core STATIC original/apps/integrity/intcheck_core.c)
add_library(sq_collector_core STATIC original/apps/collector/collector_core.c)
target_link_libraries(sq_collector_core PUBLIC sq_common)

add_library(sq_ota_core STATIC original/apps/otad/ota_core.c)
target_link_libraries(sq_ota_core PUBLIC sq_crypto)
add_library(sq_uplink_core STATIC original/apps/uplink/uplink_core.c)
target_link_libraries(sq_uplink_core PUBLIC sq_crypto)

add_library(sq_advisor_core STATIC original/apps/advisor/advisor_core.c original/apps/advisor/jobs.c original/apps/advisor/retrieval.c original/apps/advisor/schedule.c)
target_link_libraries(sq_advisor_core PUBLIC sq_common)

add_library(sq_dash_core STATIC original/apps/dashboard/dash_core.c)
target_link_libraries(sq_dash_core PUBLIC sq_common)
add_library(sq_libssl STATIC IMPORTED)
set_target_properties(sq_libssl PROPERTIES IMPORTED_LOCATION "${SQ_OPENSSL_LIBDIR}/libssl.a" INTERFACE_INCLUDE_DIRECTORIES "${SQ_OPENSSL_INC}")
add_library(sq_dash_auth STATIC original/apps/dashboard/dash_auth.c)
target_link_libraries(sq_dash_auth PUBLIC sq_libcrypto sq_common)      # libcrypto's sockets code needs libsocket on QNX

# --- on-vehicle daemons and tools (build for QNX and host) -----------------
add_executable(hsmd original/apps/hsmd/hsm_core.c original/apps/hsmd/hsmd_main.c)
target_link_libraries(hsmd sq_crypto)
add_executable(hsmctl original/apps/hsmd/hsmctl.c)
target_link_libraries(hsmctl sq_hsmclient sq_crypto)
add_executable(sentineld original/apps/sentinel/sentineld.c)
target_link_libraries(sentineld sq_sentinel_core)
add_executable(gated original/apps/gate/gated.c)
target_link_libraries(gated sq_gate_core sq_hsmclient sq_crypto)
add_executable(actd original/apps/actd/actd.c)
target_link_libraries(actd sq_common sq_crypto ${SQ_SYS_LIBS})
add_executable(gatectl original/apps/gate/gatectl.c)
target_link_libraries(gatectl sq_common)
add_library(sq_modeld_core STATIC original/apps/modeld/modeld_core.c)
target_link_libraries(sq_modeld_core PUBLIC sq_common)
add_executable(modeld original/apps/modeld/modeld.c)
target_link_libraries(modeld sq_modeld_core sq_crypto)
add_executable(detectd original/apps/detect/detectd.c)
target_link_libraries(detectd sq_detect_core)
add_executable(pfband original/apps/pfban/pfband.c)
target_link_libraries(pfband sq_pfban_core)
add_executable(memwatchd original/apps/memwatch/memwatchd.c)
target_link_libraries(memwatchd sq_memwatch_core)
add_executable(sandbox-run original/apps/memwatch/sandbox_run.c)
target_link_libraries(sandbox-run sq_common)
if(SQ_QNX)
  target_link_libraries(sandbox-run secpol)   # secpol_transition_type() lives in libsecpol
endif()
add_executable(intcheck original/apps/integrity/intcheck.c)
target_link_libraries(intcheck sq_intcheck_core sq_hsmclient)
add_executable(collectord original/apps/collector/collectord.c)
target_link_libraries(collectord sq_collector_core)
add_executable(dashd original/apps/dashboard/dashd.c)
target_link_libraries(dashd sq_dash_core sq_dash_auth sq_libssl sq_libcrypto ${SQ_SYS_LIBS})      # libssl needs the socket library after it
add_executable(sq-dashtool original/apps/tools/sq_dashtool.c)
target_link_libraries(sq-dashtool sq_dash_auth sq_libcrypto ${SQ_SYS_LIBS})
add_executable(otad original/apps/otad/otad.c)
target_link_libraries(otad sq_ota_core)
add_executable(uplinkd original/apps/uplink/uplinkd.c)
target_link_libraries(uplinkd sq_uplink_core sq_hsmclient)

add_executable(advisor original/apps/advisor/advisor.c original/apps/advisor/run_jobs.c)
target_link_libraries(advisor sq_advisor_core sq_hsmclient)
add_executable(pqc-inventory original/apps/tools/pqc_inventory.c)
target_link_libraries(pqc-inventory sq_hsmclient)

# --- laptop tools (host only): keys, OTA signing, Q-day simulator, uplink receiver
if(NOT SQ_QNX)
  add_executable(sq-keygen original/apps/tools/sq_keygen.c)
  target_link_libraries(sq-keygen sq_crypto)
  add_executable(ota-sign original/apps/tools/ota_sign.c)
  target_link_libraries(ota-sign sq_ota_core)
  add_executable(qday-sim original/apps/tools/qday_sim.c)
  target_link_libraries(qday-sim sq_ota_core sq_uplink_core)
  add_executable(uplink-recv original/apps/tools/uplink_recv.c)
  target_link_libraries(uplink-recv sq_uplink_core)
endif()

if(NOT SQ_QNX)
  enable_testing()
  set(SQ_TESTS test_crypto test_hsm_core test_someip_rules test_gate test_pfban test_memwatch test_dash_core test_dash_auth test_intcheck test_collector test_ota test_uplink test_advisor test_attack test_lognovelty test_detect test_jobs test_modeld test_schedule)
  foreach(t ${SQ_TESTS})
    add_executable(${t} original/tests/${t}.c)
    add_test(NAME ${t} COMMAND ${t} WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/original/tests)
  endforeach()
  add_test(NAME test_pi_image COMMAND ${CMAKE_SOURCE_DIR}/original/tests/test_pi_image.sh)
  target_link_libraries(test_crypto sq_crypto)
  target_sources(test_hsm_core PRIVATE original/apps/hsmd/hsm_core.c)
  target_link_libraries(test_hsm_core sq_crypto)
  target_link_libraries(test_someip_rules sq_sentinel_core)
  target_link_libraries(test_gate sq_gate_core)
  target_link_libraries(test_pfban sq_pfban_core)
  target_link_libraries(test_lognovelty sq_pfban_core)
  target_link_libraries(test_detect sq_detect_core)
  target_link_libraries(test_jobs sq_advisor_core)
  target_link_libraries(test_schedule sq_advisor_core)
  target_link_libraries(test_modeld sq_modeld_core)
  target_link_libraries(test_memwatch sq_memwatch_core)
  target_link_libraries(test_dash_core sq_dash_core)
  target_link_libraries(test_dash_auth sq_dash_auth)
  target_include_directories(test_dash_auth PRIVATE ${CMAKE_SOURCE_DIR}/original/apps/dashboard)
  target_link_libraries(test_intcheck sq_intcheck_core sq_crypto)
  target_link_libraries(test_collector sq_collector_core)
  target_link_libraries(test_ota sq_ota_core)
  target_link_libraries(test_uplink sq_uplink_core)
  target_link_libraries(test_advisor sq_advisor_core)
  target_link_libraries(test_attack sq_common)
endif()

install(TARGETS modeld detectd hsmd hsmctl sentineld gated actd gatectl pfband memwatchd sandbox-run dashd sq-dashtool intcheck collectord otad uplinkd advisor pqc-inventory RUNTIME DESTINATION bin)
install(DIRECTORY original/apps/dashboard/www/ DESTINATION www)
install(DIRECTORY config/ DESTINATION etc/sentinel)
