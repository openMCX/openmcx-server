cmake_minimum_required(VERSION 3.22)
project(openmcx VERSION 0.1.0 LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
include(CTest)
find_package(PkgConfig REQUIRED)
# The SIP stack of the SIP engine (include/mcx/sip.hpp): reSIProcate (dependencies/resiprocate), in /opt/resiprocate
# on the development image or wherever CMAKE_PREFIX_PATH points.
find_path(RESIPROCATE_INCLUDE_DIR resip/dum/DialogUsageManager.hxx HINTS /opt/resiprocate/include REQUIRED)
find_library(RESIPROCATE_DUM_LIBRARY dum HINTS /opt/resiprocate/lib REQUIRED)
find_library(RESIPROCATE_RESIP_LIBRARY resip HINTS /opt/resiprocate/lib REQUIRED)
find_library(RESIPROCATE_RUTIL_LIBRARY rutil HINTS /opt/resiprocate/lib REQUIRED)
find_library(RESIPROCATE_ARES_LIBRARY resipares HINTS /opt/resiprocate/lib REQUIRED)
pkg_check_modules(XML REQUIRED IMPORTED_TARGET libxml-2.0)
pkg_check_modules(CURL REQUIRED IMPORTED_TARGET libcurl)
pkg_check_modules(NGHTTP2 REQUIRED IMPORTED_TARGET libnghttp2)
pkg_check_modules(SRTP REQUIRED IMPORTED_TARGET libsrtp2)
pkg_check_modules(OPENH264 REQUIRED IMPORTED_TARGET openh264)
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
# reSIProcate's stack, DUM and their resolver, with OpenSSL for its TLS.
add_library(mcx_resiprocate INTERFACE)
target_include_directories(mcx_resiprocate SYSTEM INTERFACE ${RESIPROCATE_INCLUDE_DIR})
target_link_libraries(mcx_resiprocate INTERFACE ${RESIPROCATE_DUM_LIBRARY} ${RESIPROCATE_RESIP_LIBRARY}
    ${RESIPROCATE_RUTIL_LIBRARY} ${RESIPROCATE_ARES_LIBRARY} OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
find_library(AMRWB_DEC opencore-amrwb REQUIRED)
find_library(AMRWB_ENC vo-amrwbenc REQUIRED)

add_library(mcx_dependencies INTERFACE)
target_include_directories(mcx_dependencies INTERFACE include)
target_link_libraries(mcx_dependencies INTERFACE
    PkgConfig::XML PkgConfig::CURL PkgConfig::SRTP OpenSSL::SSL OpenSSL::Crypto
    ${AMRWB_DEC} ${AMRWB_ENC} Threads::Threads)

if(BUILD_TESTING)
    add_executable(test_admission tests/test_admission.cpp)
    target_include_directories(test_admission PRIVATE include)
    add_test(NAME admission COMMAND test_admission)
    add_executable(test_dependencies tests/test_dependencies.cpp)
    target_link_libraries(test_dependencies PRIVATE mcx_resiprocate mcx_dependencies)
    add_test(NAME dependencies COMMAND test_dependencies)
    # The request values of the servers (src/server/request_values.hpp, header only).
    add_executable(test_server_values tests/test_server_values.cpp)
    target_include_directories(test_server_values PRIVATE src/server)
    add_test(NAME server_values COMMAND test_server_values)
    # The lifetime of the MCData server's media-plane transfer record (src/mcdata/transfer_record.hpp, header only).
    add_executable(test_transfer_record tests/test_transfer_record.cpp)
    target_include_directories(test_transfer_record PRIVATE src/mcdata)
    add_test(NAME transfer_record COMMAND test_transfer_record)
    # The MCData server's authorisation and media plane decisions (src/mcdata/media_rules.hpp, header only).
    add_executable(test_media_rules tests/test_media_rules.cpp)
    target_include_directories(test_media_rules PRIVATE src/mcdata)
    add_test(NAME media_rules COMMAND test_media_rules)
    # The end-to-end security of MCData ad hoc groups (src/mcdata/adhoc_security.hpp, header only).
    add_executable(test_mcdata_adhoc_security tests/test_mcdata_adhoc_security.cpp)
    target_include_directories(test_mcdata_adhoc_security PRIVATE src/mcdata include)
    target_link_libraries(test_mcdata_adhoc_security PRIVATE mcx_core)
    add_test(NAME mcdata_adhoc_security COMMAND test_mcdata_adhoc_security)
    # The latching of a client's media addresses (include/mcx/latching.hpp, header only; RFC 4961).
    add_executable(test_latching tests/test_latching.cpp)
    target_include_directories(test_latching PRIVATE include)
    add_test(NAME latching COMMAND test_latching)
    # The MCData server's lab-only reactions (src/mcdata/lab_hooks.hpp, header only).
    add_executable(test_lab_hooks tests/test_lab_hooks.cpp)
    target_include_directories(test_lab_hooks PRIVATE src/mcdata)
    add_test(NAME lab_hooks COMMAND test_lab_hooks)
    # The decisions of the MCData server features of step 6 package D (src/mcdata/server_features.hpp, header only).
    add_executable(test_mcdata_features tests/test_mcdata_features.cpp)
    target_include_directories(test_mcdata_features PRIVATE src/mcdata)
    target_link_libraries(test_mcdata_features PRIVATE mcx_dependencies)
    add_test(NAME mcdata_features COMMAND test_mcdata_features)
endif()

add_library(mcx_keying src/security/keying.cpp src/security/key_documents.cpp src/security/eccsi.cpp
    src/security/sakke.cpp)
target_link_libraries(mcx_keying PUBLIC mcx_dependencies)
target_compile_options(mcx_keying PRIVATE -Wall -Wextra -Wpedantic)
add_executable(mcx-keytool src/keytool/keytool.cpp)
target_link_libraries(mcx-keytool PRIVATE mcx_keying)
add_library(mcx_core src/media/floor.cpp src/media/non_controlling.cpp src/media/mbms.cpp src/media/pre_established.cpp src/media/media.cpp src/media/video.cpp src/media/transmission.cpp src/protocol/affiliation.cpp src/protocol/bodies.cpp src/protocol/conference.cpp src/protocol/functional_alias.cpp src/protocol/group_dynamic_data.cpp src/protocol/mbms_usage.cpp src/protocol/location.cpp src/protocol/profiles.cpp src/protocol/reginfo.cpp src/protocol/resource_lists.cpp src/protocol/refer.cpp src/protocol/ice_sdp.cpp src/protocol/sdp.cpp src/protocol/service_info.cpp src/protocol/xml_support.cpp src/protocol/mcdata.cpp src/media/msrp.cpp src/media/ipconn.cpp src/security/http.cpp src/security/crl.cpp src/security/security.cpp src/security/xml_security.cpp src/security/c14n11.cpp src/security/transport_keys.cpp src/security/kms_xml_signature.cpp src/location/location.cpp src/location/seal_location.cpp)
target_link_libraries(mcx_core PUBLIC mcx_dependencies PkgConfig::OPENH264)
# TS 33.180 annex D: the KMS documents sign, verify and unwrap with the transport keys of mcx_core.
target_link_libraries(mcx_keying PUBLIC mcx_core)
target_link_libraries(mcx-keytool PRIVATE mcx_core)
target_compile_options(mcx_core PRIVATE -Wall -Wextra -Wpedantic)
if(BUILD_TESTING)
    foreach(component floor pre_established refer ice_sdp media video transmission protocol mcdata msrp ipconn http http_crl security protected_call private_call adhoc_call xml_security transport_keys location warning seal_location srtcp_index floor_rekey group_dynamic_data priority_receipt remote_floor non_controlling acknowledged_call)
        add_executable(test_${component} tests/test_${component}.cpp)
        target_link_libraries(test_${component} PRIVATE mcx_core)
        add_test(NAME ${component} COMMAND test_${component})
    endforeach()
    # The MC service information documents the protocol library writes, validated against TS 24.379 / TS 24.281
    # annex F.1.2 (tests/schemas).
    add_executable(test_service_info_schema tests/test_service_info_schema.cpp)
    target_link_libraries(test_service_info_schema PRIVATE mcx_core)
    add_test(NAME service_info_schema COMMAND test_service_info_schema ${CMAKE_CURRENT_SOURCE_DIR}/tests/schemas)
    # Skipped (exit 77) when libsrtp lacks OpenMCS's patch (dependencies/libsrtp), as on an older development image.
    set_tests_properties(srtcp_index floor_rekey PROPERTIES SKIP_RETURN_CODE 77)
    add_executable(test_key_client tests/test_key_client.cpp src/security/key_client.cpp)
    target_link_libraries(test_key_client PRIVATE mcx_keying mcx_core)
    add_test(NAME key_client COMMAND test_key_client)
    add_executable(test_kms_xml_signature tests/test_kms_xml_signature.cpp)
    target_link_libraries(test_kms_xml_signature PRIVATE mcx_keying mcx_core)
    add_test(NAME kms_xml_signature COMMAND test_kms_xml_signature)
    foreach(component keying key_documents uid_form)
        add_executable(test_${component} tests/test_${component}.cpp)
        target_link_libraries(test_${component} PRIVATE mcx_keying)
        add_test(NAME ${component} COMMAND test_${component})
    endforeach()
    # The ECCSI and SAKKE primitives (src/security/ibe.hpp, private) and the RFC 6507 and RFC 6508 test vectors. The
    # known-answer hooks (caller-chosen ephemerals) are compiled into this test's own copy of the sources only, never
    # into mcx_keying.
    add_executable(test_ibe tests/test_ibe.cpp src/security/eccsi.cpp src/security/sakke.cpp)
    target_include_directories(test_ibe PRIVATE src/security)
    target_compile_definitions(test_ibe PRIVATE MCX_IBE_KNOWN_ANSWER)
    target_link_libraries(test_ibe PRIVATE OpenSSL::Crypto)
    add_test(NAME ibe COMMAND test_ibe)
    # Hostile inputs to the primitives: malformed and off-subgroup points, out-of-range values, inconsistent KMS
    # secrets, mutated signatures and Encapsulated Data.
    add_executable(test_ibe_hostile tests/test_ibe_hostile.cpp)
    target_include_directories(test_ibe_hostile PRIVATE src/security)
    target_link_libraries(test_ibe_hostile PRIVATE mcx_keying)
    add_test(NAME ibe_hostile COMMAND test_ibe_hostile)
    # The reSIProcate prototype (prototype/resiprocate/README.md): built when the prototype is in the tree (an image
    # build copies only what the programs need); no program links it.
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/prototype/resiprocate")
        add_executable(test_resip_probe prototype/resiprocate/resip_probe.cpp)
        target_link_libraries(test_resip_probe PRIVATE mcx_resiprocate)
        add_test(NAME resip_probe COMMAND test_resip_probe)
        # reSIProcate looks for TLS certificates in $HOME/.sipCerts and logs when it is missing.
        set_tests_properties(resip_probe PROPERTIES ENVIRONMENT "HOME=${CMAKE_CURRENT_BINARY_DIR}")
        # IMS AKA registration over reSIProcate against a lab's P-CSCF (prototype/resiprocate/run-aka-probe.sh): not a
        # ctest, it needs the lab and CAP_NET_ADMIN.
        add_executable(aka_probe prototype/resiprocate/aka_probe.cpp prototype/resiprocate/runtime_shim.cpp
            src/security/xfrm.cpp)
        target_include_directories(aka_probe PRIVATE include)
        target_link_libraries(aka_probe PRIVATE mcx_ims_aka mcx_resiprocate)
        # SIP over TLS with the TLS profile (prototype/resiprocate/run-tls-probe.sh): not a ctest, it needs the openssl
        # tool and test certificates.
        add_executable(tls_probe prototype/resiprocate/tls_probe.cpp)
        target_include_directories(tls_probe PRIVATE include)
        target_link_libraries(tls_probe PRIVATE mcx_resiprocate)
    endif()
endif()

# IMS AKA in the UE (TS 33.203): the software ISIM on hostap's MILENAGE, vendored unmodified in dependencies/hostap
# (README.md there) and checked here against its pinned SHA-256. The IPsec SAs over XFRM (src/security/xfrm.cpp) are
# part of mcx_sip, which uses them.
foreach(vendored "milenage.c=67065ba6346dffe80fe50929f44ac15f81e49f2e02044b12249b0743e725ef4c"
                 "milenage.h=2bf1176fcd1d82f292f53a802df5af48e86c194c8d7ee586c596f8f2324b8e50")
    string(REPLACE "=" ";" vendored "${vendored}")
    list(GET vendored 0 vendored_file)
    list(GET vendored 1 vendored_sha256)
    file(SHA256 "${CMAKE_CURRENT_SOURCE_DIR}/dependencies/hostap/${vendored_file}" actual_sha256)
    if(NOT actual_sha256 STREQUAL vendored_sha256)
        message(FATAL_ERROR "dependencies/hostap/${vendored_file} is not the pinned hostap file (SHA-256 ${actual_sha256})")
    endif()
endforeach()
add_library(mcx_ims_aka src/security/ims_aka.cpp src/security/hostap_aes.cpp dependencies/hostap/milenage.c)
target_include_directories(mcx_ims_aka PUBLIC include
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/security ${CMAKE_CURRENT_SOURCE_DIR}/src/security/hostap
    ${CMAKE_CURRENT_SOURCE_DIR}/dependencies/hostap)
target_link_libraries(mcx_ims_aka PUBLIC OpenSSL::Crypto)
target_compile_options(mcx_ims_aka PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Wpedantic>)
set_target_properties(mcx_ims_aka PROPERTIES POSITION_INDEPENDENT_CODE ON)
if(BUILD_TESTING)
    add_executable(test_ims_aka tests/test_ims_aka.cpp)
    target_include_directories(test_ims_aka PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/security ${CMAKE_CURRENT_SOURCE_DIR}/src/security/hostap
        ${CMAKE_CURRENT_SOURCE_DIR}/dependencies/hostap)
    target_link_libraries(test_ims_aka PRIVATE mcx_ims_aka)
    add_test(NAME ims_aka COMMAND test_ims_aka)
endif()

# N5: the MC service server in the 5GC AF role (TS 29.514 Npcf_PolicyAuthorization), used by the MCPTT and MCVideo
# servers only with a "pcf" block in their configuration.
add_library(mcx_af src/common/af.cpp src/common/h2.cpp)
target_include_directories(mcx_af PUBLIC include)
target_link_libraries(mcx_af PUBLIC mcx_dependencies PRIVATE PkgConfig::NGHTTP2)
target_compile_options(mcx_af PRIVATE -Wall -Wextra -Wpedantic)
if(BUILD_TESTING)
    add_executable(test_af tests/test_af.cpp)
    target_link_libraries(test_af PRIVATE mcx_af)
    add_test(NAME af COMMAND test_af)
endif()

add_library(mcx_diameter src/common/diameter.cpp src/common/rx_dictionary.cpp)
target_include_directories(mcx_diameter PUBLIC include)
target_link_libraries(mcx_diameter PUBLIC fdcore fdproto Threads::Threads)
target_compile_options(mcx_diameter PRIVATE -Wall -Wextra -Wpedantic)
# Rx: the MC service server in the AF role towards the PCRF (TS 29.214, MCPTT-5), used by the MCPTT and MCVideo
# servers only with an "rx" block in their configuration; on the process's freeDiameter core (mcx_diameter).
add_library(mcx_rx src/common/rx.cpp)
target_include_directories(mcx_rx PUBLIC include PRIVATE src/common)
target_link_libraries(mcx_rx PUBLIC mcx_af mcx_diameter)
target_compile_options(mcx_rx PRIVATE -Wall -Wextra -Wpedantic)
add_executable(mcx-user-db src/user_db/user_db.cpp)
target_link_libraries(mcx-user-db PRIVATE mcx_diameter)
if(BUILD_TESTING)
    add_executable(test_diameter tests/test_diameter.cpp)
    target_link_libraries(test_diameter PRIVATE mcx_diameter)
    add_test(NAME diameter_sctp COMMAND test_diameter $<TARGET_FILE:mcx-user-db>)
    set_tests_properties(diameter_sctp PROPERTIES TIMEOUT 30 RUN_SERIAL TRUE)
    add_executable(test_rx tests/test_rx.cpp)
    target_include_directories(test_rx PRIVATE src/common)
    target_link_libraries(test_rx PRIVATE mcx_rx)
    add_test(NAME rx COMMAND test_rx)
    set_tests_properties(rx PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
endif()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/sip/sip_engine.cpp")
    # The SIP engine on reSIProcate (src/sip/) and its stack-independent helpers (src/sip_common/).
    add_library(mcx_sip src/media/ice.cpp src/media/stun.cpp src/sip/incoming.cpp src/sip/lifecycle.cpp
        src/sip/messages.cpp src/sip/requests.cpp src/sip/sip_engine.cpp src/sip/tls_security.cpp src/sip/ims_aka.cpp
        src/sip/aka_transports.cpp src/sip/dialogs.cpp src/sip_common/sip_common.cpp src/common/runtime.cpp
        src/common/multicast.cpp src/security/key_client.cpp src/security/xfrm.cpp)
    target_link_libraries(mcx_sip PUBLIC mcx_core mcx_keying mcx_ims_aka)
    target_link_libraries(mcx_sip PRIVATE mcx_resiprocate)
    target_include_directories(mcx_sip PRIVATE src/sip_common)
    target_compile_options(mcx_sip PRIVATE -Wall -Wextra -Wpedantic)
    # The service parts shared by the MCPTT and MCVideo core and the MCData server:
    # each reaches its server through a small host interface, called per request.
    add_library(mcx_service_parts STATIC
        src/server/parts/affiliation_subscriptions.cpp
        src/server/parts/alias_registry.cpp
        src/server/parts/common_services.cpp
        src/server/parts/location_service.cpp
        src/server/parts/peer_protection.cpp
        src/server/parts/peer_registration.cpp
        src/server/parts/peers.cpp
        src/server/parts/program.cpp
        src/server/parts/served_users.cpp
        src/server/parts/service_config_client.cpp
        src/server/parts/settings_subscriptions.cpp
        src/server/parts/message_parts.cpp)
    target_include_directories(mcx_service_parts PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src/server)
    target_link_libraries(mcx_service_parts PUBLIC mcx_sip)
    target_compile_options(mcx_service_parts PRIVATE -Wall -Wextra -Wpedantic)
    set_target_properties(mcx_service_parts PROPERTIES INTERPROCEDURAL_OPTIMIZATION ON)
    # The shared core of the MCPTT and MCVideo servers: one class, McServer, declared in src/server/server.hpp,
    # whose member functions are defined one topic per file.
    add_library(mcx_server_core STATIC
        src/server/adhoc.cpp
        src/server/affiliation.cpp
        src/server/affiliation_requests.cpp
        src/server/ambient.cpp
        src/server/configuration.cpp
        src/server/functional_alias.cpp
        src/server/functional_alias_split.cpp
        src/server/group_call.cpp
        src/server/group_documents.cpp
        src/server/group_dynamic_data.cpp
        src/server/pre_session.cpp
        src/server/pre_session_split.cpp
        src/server/split.cpp
        src/server/split_relay.cpp
        src/server/location.cpp
        src/server/media.cpp
        src/server/multicast.cpp
        src/server/mbms.cpp
        src/server/non_controlling.cpp
        src/server/notices.cpp
        src/server/policy.cpp
        src/server/priority.cpp
        src/server/private_call.cpp
        src/server/private_services.cpp
        src/server/regroup.cpp
        src/server/seal_location.cpp
        src/server/server.cpp
        src/server/service_parts.cpp
        src/server/service_info.cpp
        src/server/settings_subscription.cpp
        src/server/sip_dispatch.cpp
        src/server/temporary_groups.cpp
        src/server/users.cpp
        src/server/xml_protection.cpp)
    target_include_directories(mcx_server_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src/server)
    target_link_libraries(mcx_server_core PUBLIC mcx_service_parts mcx_diameter mcx_af mcx_rx)
    target_compile_options(mcx_server_core PRIVATE -Wall -Wextra -Wpedantic)
    # Link-time optimisation: the split into files and programs must not cost the inlining the single file had.
    set_target_properties(mcx_server_core PROPERTIES INTERPROCEDURAL_OPTIMIZATION ON)
    # The MCPTT server: class McpttServer (src/mcptt/mcptt_server.hpp) on the shared core, with floor control.
    add_executable(openmcx-mcptt-server
        src/mcptt/floor_control.cpp
        src/mcptt/main.cpp
        src/mcptt/mcptt_server.cpp)
    target_link_libraries(openmcx-mcptt-server PRIVATE mcx_server_core)
    target_compile_options(openmcx-mcptt-server PRIVATE -Wall -Wextra -Wpedantic)
    set_target_properties(openmcx-mcptt-server PROPERTIES INTERPROCEDURAL_OPTIMIZATION ON)
    # The MCVideo server: class McvideoServer (src/mcvideo/mcvideo_server.hpp) on the shared core, with
    # transmission control, the video relay, and video push and pull with this server.
    add_executable(openmcx-mcvideo-server
        src/mcvideo/lab_commands.cpp
        src/mcvideo/main.cpp
        src/mcvideo/mcvideo_server.cpp
        src/mcvideo/recording.cpp
        src/mcvideo/non_controlling.cpp
        src/mcvideo/transmission_control.cpp
        src/mcvideo/video_media.cpp
        src/mcvideo/video_push_pull.cpp)
    target_link_libraries(openmcx-mcvideo-server PRIVATE mcx_server_core)
    target_compile_options(openmcx-mcvideo-server PRIVATE -Wall -Wextra -Wpedantic)
    set_target_properties(openmcx-mcvideo-server PROPERTIES INTERPROCEDURAL_OPTIMIZATION ON)
    # The MCData server: one class, declared in src/mcdata/data_server.hpp, whose member functions
    # are defined one topic per file.
    add_executable(openmcx-mcdata-server
        src/mcdata/adhoc_alert.cpp
        src/mcdata/adhoc_session.cpp
        src/mcdata/affiliation_others.cpp
        src/mcdata/authorisation.cpp
        src/mcdata/conference_event.cpp
        src/mcdata/data_server.cpp
        src/mcdata/deferred_list.cpp
        src/mcdata/delivery.cpp
        src/mcdata/emergency_alert.cpp
        src/mcdata/file_distribution.cpp
        src/mcdata/functional_alias.cpp
        src/mcdata/group_documents.cpp
        src/mcdata/group_dynamic_data.cpp
        src/mcdata/ipconn.cpp
        src/mcdata/lab_hooks.cpp
        src/mcdata/location.cpp
        src/mcdata/main.cpp
        src/mcdata/media_delivery.cpp
        src/mcdata/media_session.cpp
        src/mcdata/regroup.cpp
        src/mcdata/message.cpp
        src/mcdata/seal_location.cpp
        src/mcdata/message_store.cpp
        src/mcdata/pre_established.cpp
        src/mcdata/pre_session_split.cpp
        src/mcdata/protection.cpp
        src/mcdata/release.cpp
        src/mcdata/sds.cpp
        src/mcdata/service_parts.cpp
        src/mcdata/settings_subscription.cpp
        src/mcdata/sip_dispatch.cpp
        src/mcdata/split.cpp)
    target_link_libraries(openmcx-mcdata-server PRIVATE mcx_service_parts)
    target_compile_options(openmcx-mcdata-server PRIVATE -Wall -Wextra -Wpedantic)
    set_target_properties(openmcx-mcdata-server PROPERTIES INTERPROCEDURAL_OPTIMIZATION ON)
    if(BUILD_TESTING)
        add_executable(test_sip tests/test_sip.cpp)
        target_link_libraries(test_sip PRIVATE mcx_sip)
        add_test(NAME sip_api COMMAND test_sip)
        # RFC 3264 section 8: the "o=" line of a dialog's SDP (SdpOrigin, src/sip_common/sip_common.hpp).
        add_executable(test_sdp_origin tests/test_sdp_origin.cpp)
        target_link_libraries(test_sdp_origin PRIVATE mcx_sip)
        add_test(NAME sdp_origin COMMAND test_sdp_origin)
        add_test(NAME sip_tls COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_sip_tls.py $<TARGET_FILE:test_sip>)
        add_test(NAME sip_tcp COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_sip_tls.py $<TARGET_FILE:test_sip> tcp)
        # reSIProcate looks for TLS certificates in $HOME/.sipCerts and logs when it is missing.
        set_tests_properties(sip_tls sip_tcp PROPERTIES TIMEOUT 45 RUN_SERIAL TRUE ENVIRONMENT "HOME=${CMAKE_CURRENT_BINARY_DIR}")
        # The service profiles (include/mcx/service.hpp) and the service parts (src/server/parts).
        foreach(component service location_service peers peer_protection alias_registry served_users settings_subscriptions affiliation_subscriptions runtime_parts service_config_client)
            add_executable(test_${component} tests/test_${component}.cpp)
            target_link_libraries(test_${component} PRIVATE mcx_service_parts)
            add_test(NAME ${component} COMMAND test_${component})
        endforeach()
        add_executable(test_runtime tests/test_runtime.cpp)
        target_link_libraries(test_runtime PRIVATE mcx_sip)
        add_test(NAME runtime_identity COMMAND test_runtime)
        add_executable(test_multicast tests/test_multicast.cpp)
        target_link_libraries(test_multicast PRIVATE mcx_sip)
        add_test(NAME multicast COMMAND test_multicast)
        # TS 24.380 clauses 8.4 to 8.6, TS 24.581 clauses 9.3 to 9.5, TS 24.379 and TS 24.281 annex F.2: the MBMS and
        # MBS subchannel control messages, the MBMS notifications and the MBMS usage information bodies.
        # RFC 8445 and RFC 5389: OpenMCS's ICE agent (src/media/ice.cpp) and its STUN messages (src/media/stun.cpp,
        # with the RFC 5769 test vectors).
        add_executable(test_stun tests/test_stun.cpp)
        target_include_directories(test_stun PRIVATE src/media)
        target_link_libraries(test_stun PRIVATE mcx_sip)
        add_test(NAME stun COMMAND test_stun)
        add_executable(test_ice tests/test_ice.cpp)
        target_include_directories(test_ice PRIVATE tests src/media)
        target_link_libraries(test_ice PRIVATE mcx_sip)
        add_test(NAME ice COMMAND test_ice)
        set_tests_properties(ice PROPERTIES TIMEOUT 60)
        add_executable(test_mbms tests/test_mbms.cpp)
        target_link_libraries(test_mbms PRIVATE mcx_core)
        add_test(NAME mbms COMMAND test_mbms)
        # TS 33.203 clauses 6.3 and 7.1: the IMS AKA UE's ESP SAs and policies over NETLINK_XFRM (src/security/xfrm.cpp);
        # without CAP_NET_ADMIN the test checks the refusal only.
        add_executable(test_xfrm tests/test_xfrm.cpp)
        target_link_libraries(test_xfrm PRIVATE mcx_sip)
        add_test(NAME xfrm COMMAND test_xfrm)
        # TS 24.229 clause 5.1.1 and TS 33.203 clause 7: the IMS AKA UE against the raw P-CSCF of
        # tests/run_ims_aka.py, over ESP (needs CAP_NET_ADMIN in its own network namespace; skipped without).
        add_executable(test_ims_aka_sip tests/test_ims_aka_sip.cpp)
        target_link_libraries(test_ims_aka_sip PRIVATE mcx_sip)
        add_test(NAME ims_aka_sip COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_ims_aka.py
                 $<TARGET_FILE:test_ims_aka_sip>)
        set_tests_properties(ims_aka_sip PROPERTIES TIMEOUT 120 RUN_SERIAL TRUE)
    endif()
    install(TARGETS openmcx-mcptt-server openmcx-mcvideo-server openmcx-mcdata-server mcx-user-db mcx-keytool RUNTIME DESTINATION bin)
endif()
