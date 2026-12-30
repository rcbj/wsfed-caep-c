cmake_minimum_required(VERSION 3.16)

# The version is VERSION's, so the library, the package and the release tag agree.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" IYA_WSFED_VERSION)
string(STRIP "${IYA_WSFED_VERSION}" IYA_WSFED_VERSION)
project(wsfed-caep-c VERSION ${IYA_WSFED_VERSION} LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)
set(CMAKE_CXX_EXTENSIONS ON)

# On when this is the top-level project (a checkout, the Docker test stage); a package
# build (a Conan recipe, add_subdirectory) turns them off and gets the library alone.
if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
  set(IYA_WSFED_TOP_LEVEL ON)
else()
  set(IYA_WSFED_TOP_LEVEL OFF)
endif()
option(IYA_WSFED_BUILD_TESTS "Build the tests" ${IYA_WSFED_TOP_LEVEL})
option(IYA_WSFED_BUILD_PROGRAMS "Build the demo and the command-line programs" ${IYA_WSFED_TOP_LEVEL})
# The test hooks (src/detail.hpp) and the tests that use them. Off by
# default, so a source build and install carries no hook; only the CI and
# Docker test stages turn it on.
option(IYA_WSFED_TEST_HOOKS "Build the test hooks into the library (tests only)" OFF)
# The embedded iya-sts PEP (iya-pep-c), as the Rust library's optional `pep`
# feature. Off builds the library without iya-pep-c, and a configuration with
# a pep section is then refused at load.
option(IYA_WSFED_PEP "Build the embedded iya-sts PEP (fetches iya-pep-c at a pinned commit)" ON)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

# 3.5: ML-DSA, SLH-DSA and the message signature API (src/sigalg.cpp).
find_package(OpenSSL 3.5 REQUIRED)
find_package(Threads REQUIRED)
find_package(LibXml2 REQUIRED)
# The standard cryptography libraries (src/crypto_table.cpp says which algorithm
# each one carries): libjwt for JWS, xmlsec1 with its OpenSSL backend for XML
# Signature and XML Encryption. Both are found through pkg-config; the Docker
# image builds them from their release archives (see Dockerfile).
find_package(PkgConfig REQUIRED)
pkg_check_modules(IYA_LIBJWT REQUIRED IMPORTED_TARGET libjwt>=3.8.0)
pkg_check_modules(IYA_XMLSEC REQUIRED IMPORTED_TARGET xmlsec1-openssl>=1.3.14)

# The embedded PEP is iya-pep, fetched at this commit (never a branch), and only
# with IYA_WSFED_PEP. Its own suite stays off. iya-pep installs itself (its
# library, headers and its iya_pep CMake package); this package's config finds
# it with find_dependency(iya_pep).
if(IYA_WSFED_PEP)
  include(FetchContent)
  FetchContent_Declare(iya_pep
    GIT_REPOSITORY https://github.com/rcbj/iya-pep-c.git
    GIT_TAG 31cf567c38acb220a7768c2dda0df8b81fb196f7)
  set(IYA_PEP_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(iya_pep)
  set(IYA_WSFED_HAS_PEP 1)
else()
  set(IYA_WSFED_HAS_PEP 0)
endif()
# iya/wsfed_build.h says whether this build has the PEP, so a consumer's
# view of the C++ header matches the library it links.
configure_file(cmake/wsfed_build.h.in ${CMAKE_CURRENT_BINARY_DIR}/generated/iya/wsfed_build.h @ONLY)

# Static or shared as BUILD_SHARED_LIBS says (static when it is unset).
add_library(iya_wsfed
  src/crypto.cpp
  src/util.cpp
  src/http.cpp
  src/config.cpp
  src/metadata.cpp
  src/signature.cpp
  src/sigalg.cpp
  src/encryption.cpp
  src/xmlenc.cpp
  src/crypto_table.cpp
  src/jose_std.cpp
  src/xmlsec_std.cpp
  src/token.cpp
  src/party.cpp
  src/ssf.cpp
  src/token_cache.cpp
  src/token_safety.cpp
  src/cli.cpp
  src/c_api.cpp)
add_library(iya::wsfed ALIAS iya_wsfed)
if(IYA_WSFED_PEP)
  target_sources(iya_wsfed PRIVATE src/pep_wire.cpp)
endif()
target_include_directories(iya_wsfed
  PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
         $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/generated>
         $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(iya_wsfed PUBLIC OpenSSL::SSL OpenSSL::Crypto Threads::Threads LibXml2::LibXml2
  PRIVATE PkgConfig::IYA_LIBJWT PkgConfig::IYA_XMLSEC)
if(IYA_WSFED_PEP)
  target_link_libraries(iya_wsfed PUBLIC iya::pep)
endif()
# The C++ headers need C++17; a consumer gets that from the target.
target_compile_features(iya_wsfed PUBLIC cxx_std_17)
set_target_properties(iya_wsfed PROPERTIES
  EXPORT_NAME wsfed
  POSITION_INDEPENDENT_CODE ON
  VERSION ${PROJECT_VERSION}
  # 0.x: every minor version may break the ABI.
  SOVERSION ${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}
  # libiya_pep is installed beside this library. Debian's DT_RUNPATH on a
  # consumer does not apply to a dependency of a dependency, so this library
  # has to name its own directory. BUILD_RPATH stays CMake's, so ctest finds
  # iya-pep under the FetchContent build tree.
  INSTALL_RPATH "$ORIGIN")

# The library, its public headers (include/ holds nothing else), and a CMake package:
#   find_package(iya_wsfed REQUIRED)
#   target_link_libraries(app PRIVATE iya::wsfed)
install(TARGETS iya_wsfed EXPORT iya_wsfedTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/generated/iya/wsfed_build.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/iya)
install(EXPORT iya_wsfedTargets NAMESPACE iya:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iya_wsfed)
configure_package_config_file(cmake/iya_wsfedConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/iya_wsfedConfig.cmake
  INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iya_wsfed)
write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/iya_wsfedConfigVersion.cmake
  COMPATIBILITY SameMinorVersion)
install(FILES
  ${CMAKE_CURRENT_BINARY_DIR}/iya_wsfedConfig.cmake
  ${CMAKE_CURRENT_BINARY_DIR}/iya_wsfedConfigVersion.cmake
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iya_wsfed)

if(IYA_WSFED_BUILD_PROGRAMS OR IYA_WSFED_BUILD_TESTS)
# The demo web app, for wsfed-demo and the tests: never installed, never in the library.
add_library(iya_wsfed_demo STATIC src/demo.cpp src/demo_c_api.cpp)
target_include_directories(iya_wsfed_demo PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(iya_wsfed_demo PUBLIC iya_wsfed)
add_executable(wsfed-caep src/cli_main.cpp)
target_link_libraries(wsfed-caep PRIVATE iya_wsfed)
add_executable(wsfed-demo src/demo_main.cpp)
target_link_libraries(wsfed-demo PRIVATE iya_wsfed_demo)
install(TARGETS wsfed-caep wsfed-demo RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(IYA_WSFED_BUILD_TESTS)
  if(IYA_WSFED_TEST_HOOKS)
    target_compile_definitions(iya_wsfed PRIVATE IYA_WSFED_TEST_HOOKS)
  endif()
add_executable(wsfed_tests tests/harness.c tests/suite.c tests/cases.c tests/trust.c)
target_link_libraries(wsfed_tests PRIVATE iya_wsfed_demo iya_wsfed OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
target_include_directories(wsfed_tests PRIVATE include)
target_compile_definitions(wsfed_tests PRIVATE IYA_WSFED_PEP_BUILT=${IYA_WSFED_HAS_PEP})
add_executable(wsfed_cpp_smoke tests/cpp_smoke.cpp)
target_link_libraries(wsfed_cpp_smoke PRIVATE iya_wsfed)
target_include_directories(wsfed_cpp_smoke PRIVATE include)
enable_testing()
set(WSFED_CASES
  TestConfigurationRequiresRealmReplyAndAMatchingKey
  TestSignalsOmittedOrTrueIsLeftOff
  TestSignalsFalseIsRecorded
  TestSignalsMustBeTrueOrFalse
  TestReadsTheSecurityTokenServiceRole
  TestXsiTypeAndIdpRoleFallback
  TestRefusesMetadataWithoutAnSTSOrSAML2
  TestWritesApplicationServiceMetadata
  TestSigninNamesRealmReplyWctxAndSAML2
  TestForceAuthnAndProtocolParams
  TestSignoutRequest
  TestSignedAssertionInA2005Response
  TestTrust13AndARawFormBody
  TestRecipientOptionalAndChecked
  TestBareBearerConfirmation
  TestUnsignedAssertionIsRefused
  TestAlteredOrWrongKeyIsRefused
  TestSignatureWrapping
  TestWrongRealmIssuerOrExpiry
  TestInResponseToIsRefused
  TestSaml11AndNonTrustAreRefused
  TestUnsolicitedAndUnknownRequests
  TestReplay
  TestDecryptsEncryptedAssertions
  TestWantAssertionsEncryptedAndTamperedCiphertext
  TestEncryptedAttributeAndMissingKey
  TestReplyURLRefusesGetWrongWaAndWresultptr
  TestSignOutCleanup
  TestStatusSuccessConstant
  TestVerifiesASetAndRefusesTheWrongKey
  TestSubjects
  TestPollStreamEndsTheNamedSessions
  TestEndOnAddsAnEndingEvent
  TestAccountEventEndsEverySession
  TestLateSetKeepsLaterSignIn
  TestForgedSetsAreReported
  TestEventCatalog
  TestHandlerAndOnEndErrorsAreStillAcknowledged
  TestOverlappingPollsHandleASetOnce
  TestRefusesATransmitterWithoutPollDelivery
  TestConfigureSignalsBehavior
  TestSignsItselfAndNamesItsKey
  TestTwoCertificatesOfOneNameHaveDifferentKeyIdentifiers
  TestGenerateKeysNamesTheCertificateAfterTheRealm
  TestSignInCleanupAndLogout
  TestLiveStatusReportsTheSignInWithoutTokens
  TestIdpCaChainIsTheTrustStore
  TestHostNameIsChecked
  TestConfigureWritesTheWholeChain
  TestGenerateKeysTakesARealmAPublicUrlAndKeepsTheNameWithCn
  TestSsfClientIdentityIsAPairAndBlankIsAbsent
  TestSubjectsHealthCountsAddAndRemove
  TestAnExpiredSessionIsNotTracked
  TestCApiDecideWithoutAPepIsUnavailable
  TestCApiReceiverOptions
)
if(IYA_WSFED_PEP)
  list(APPEND WSFED_CASES
    TestCApiDecidePermitAndDenyFromAStub
    TestCApiDecideSessionDeniesAnUntrackedSession
    TestCApiPepStatus)
else()
  list(APPEND WSFED_CASES TestAPepSectionIsRefusedWithoutThePep)
endif()
foreach(case ${WSFED_CASES})
  add_test(NAME ${case} COMMAND wsfed_tests ${case})
  set_tests_properties(${case} PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
endforeach()
# The concurrency suite (tests/concurrency.cpp): one ctest per concurrency_* case.
add_executable(wsfed_concurrency tests/concurrency.cpp)
target_link_libraries(wsfed_concurrency PRIVATE iya_wsfed_demo iya_wsfed OpenSSL::Crypto Threads::Threads)
if(IYA_WSFED_TEST_HOOKS)
  target_compile_definitions(wsfed_concurrency PRIVATE IYA_WSFED_TEST_HOOKS)
endif()
target_include_directories(wsfed_concurrency PRIVATE include ${CMAKE_CURRENT_SOURCE_DIR}/src)
set(CONCURRENCY_CASES
  concurrency_receiver_destroyed_from_its_own_handler
  concurrency_receiver_moved_while_starting
  concurrency_stop_waits_for_the_running_handler
  concurrency_poll_versus_stop
  concurrency_track_and_untrack_of_one_person
  concurrency_c_getters_return_each_caller_its_own_answer
  concurrency_session_index_is_shared
  concurrency_one_response_signs_in_once
  concurrency_demo_revocation_ends_only_its_subject
  concurrency_demo_serves_users_in_parallel
  concurrency_demo_idle_client_does_not_block_others
  tc_envelope
  tc_lifetimes
  tc_redaction
  tc_hardening
  tc_concurrency_sealed_index
  ssf_repeated_member_refused
  ssf_tolerance_is_bounded
)
if(IYA_WSFED_TEST_HOOKS)
  list(APPEND CONCURRENCY_CASES ssf_lost_take_is_a_removal_failure ssf_redelivery_keeps_sign_in_after_first_failure)
endif()
foreach(case ${CONCURRENCY_CASES})
  add_test(NAME ${case} COMMAND wsfed_concurrency ${case})
  set_tests_properties(${case} PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} TIMEOUT 120)
endforeach()
add_test(NAME CppSmoke COMMAND wsfed_cpp_smoke)
# The signature interop vectors (tests/vectors, made by iya-sts's signer) through
# VerifyCompactJws and VerifyEnveloped.
add_executable(wsfed_sig_vectors tests/sig_vectors.cpp)
target_include_directories(wsfed_sig_vectors PRIVATE src tests)
target_compile_definitions(wsfed_sig_vectors PRIVATE SIG_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors")
target_link_libraries(wsfed_sig_vectors PRIVATE iya_wsfed OpenSSL::Crypto)
set(SIG_VECTOR_CASES
  TestEveryValidJwsVectorVerifies
  TestEveryInvalidJwsVectorIsRefused
  TestHmacVectorsAreRefusedAsSecurityEventTokens
  TestTheAlgorithmNamedEd25519Verifies
  TestEveryListedAlgorithmHasAPassingVector
  TestEdDSACurveComesFromTheKey
  TestAnAkpKeyMustNameItsAlgorithm
  TestEveryValidXmlVectorVerifies
  TestEveryInvalidXmlVectorIsRefused
  TestXmlEcdsaAcceptsDerAsWellAsRaw)
foreach(case ${SIG_VECTOR_CASES})
  add_test(NAME ${case} COMMAND wsfed_sig_vectors ${case})
endforeach()
set_tests_properties(CppSmoke PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
# The algorithm table (src/crypto_table.cpp): a row for every algorithm, what
# each Iya row waits for, both providers at once from a barrier, and strict
# base64url.
add_executable(crypto_table_tests tests/crypto_table.cpp)
target_include_directories(crypto_table_tests PRIVATE src tests)
target_compile_definitions(crypto_table_tests PRIVATE SIG_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors"
  OUTBOUND_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/outbound")
target_link_libraries(crypto_table_tests PRIVATE iya_wsfed OpenSSL::Crypto Threads::Threads)
set(CRYPTO_TABLE_CASES
  TestEveryAlgorithmHasOneRow
  TestEveryIyaRowNamesWhatItWaitsFor
  TestStandardAndIyaRowsRunInParallel
  TestNonCanonicalBase64urlIsRefused
  TestPssSaltIsHashLength
  TestDuplicateMemberNameIsRefused
  TestDeepNestingIsRefused
  TestXmlProviderRefusesAKeyItCannotUse
  TestSignatureMethodWithAChildIsRefused)
foreach(name ${CRYPTO_TABLE_CASES})
  add_test(NAME ${name} COMMAND crypto_table_tests ${name})
  set_tests_properties(${name} PROPERTIES TIMEOUT 300)
endforeach()
# What the relying party decrypts: tests/vectors/outbound/xmlenc (made by iya-sts's
# encryption code), CBC, the metadata and the key rules (tests/outbound.cpp).
add_executable(wsfed_outbound tests/outbound.cpp)
target_include_directories(wsfed_outbound PRIVATE src tests)
target_compile_definitions(wsfed_outbound PRIVATE OUTBOUND_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/outbound")
target_link_libraries(wsfed_outbound PRIVATE iya_wsfed OpenSSL::Crypto)
set(OUTBOUND_CASES
  TestEveryXmlencVectorDecrypts
  TestEveryXmlencVectorFailsWithTheOneError
  TestCbcNeedsTheOptInAndUsesXmlEncPadding
  TestEveryDecryptedAlgorithmHasAPassingCase
  TestErrorsNameNoOtherRuntime
  TestKeyRulesAndGeneration
  TestMetadataAdvertisesWhatIsAccepted)
foreach(case ${OUTBOUND_CASES})
  add_test(NAME ${case} COMMAND wsfed_outbound ${case})
endforeach()
if(IYA_WSFED_PEP)
add_executable(wsfed_pep_tests tests/pep_tests.cpp)
target_link_libraries(wsfed_pep_tests PRIVATE iya_wsfed_demo iya_wsfed OpenSSL::Crypto)
target_include_directories(wsfed_pep_tests PRIVATE include ${CMAKE_CURRENT_SOURCE_DIR}/src)
add_test(NAME PepSuite COMMAND wsfed_pep_tests)
set_tests_properties(PepSuite PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} TIMEOUT 60)
add_executable(wsfed_demo_flow_tests tests/demo_flow.cpp)
target_link_libraries(wsfed_demo_flow_tests PRIVATE iya_wsfed_demo iya_wsfed OpenSSL::Crypto Threads::Threads)
target_include_directories(wsfed_demo_flow_tests PRIVATE include ${CMAKE_CURRENT_SOURCE_DIR}/src)
add_test(NAME demo_flow_matches_the_policy COMMAND wsfed_demo_flow_tests)
set_tests_properties(demo_flow_matches_the_policy PROPERTIES TIMEOUT 120)
endif()
endif()
