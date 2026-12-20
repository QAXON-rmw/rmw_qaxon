cmake_minimum_required(VERSION 3.16)
project(rmw_qaxon)

find_package(ament_cmake_ros REQUIRED)
find_package(rmw REQUIRED)
find_package(rcutils REQUIRED)
find_package(rosidl_typesupport_c REQUIRED)
find_package(rosidl_typesupport_cpp REQUIRED)
find_package(rosidl_typesupport_introspection_c REQUIRED)
find_package(rosidl_typesupport_introspection_cpp REQUIRED)
find_package(rosidl_runtime_c REQUIRED)
find_package(rosidl_typesupport_fastrtps_c REQUIRED)
find_package(rosidl_typesupport_fastrtps_cpp REQUIRED)
find_package(fastcdr REQUIRED)
find_package(pluginlib REQUIRED)
find_package(OpenSSL REQUIRED)

# Build the Rust library via cargo
set(CARGO_TARGET_DIR "${CMAKE_CURRENT_BINARY_DIR}/cargo")
set(QAXON_CORE_SRC "${CMAKE_CURRENT_SOURCE_DIR}/../qaxon_core")
set(QAXON_CORE_LIB "${CARGO_TARGET_DIR}/release/libqaxon_core.a")
set(QAXON_DAEMON_BIN "${CARGO_TARGET_DIR}/release/qaxon_daemon")
set(QAXON_BROKER_BIN "${CARGO_TARGET_DIR}/release/qaxon_broker")
set(QAXON_QKD_PROVISION_BIN "${CARGO_TARGET_DIR}/release/qaxon_qkd_provision")

add_custom_target(qaxon_core ALL
    COMMAND "${CMAKE_COMMAND}" -E env
        --unset=MAKEFLAGS
        --unset=MFLAGS
        --unset=CARGO_MAKEFLAGS
        cargo build --release --locked --manifest-path "${QAXON_CORE_SRC}/Cargo.toml"
        --target-dir "${CARGO_TARGET_DIR}"
    BYPRODUCTS "${CARGO_TARGET_DIR}/release/libqaxon_core.a"
               "${QAXON_DAEMON_BIN}"
               "${QAXON_BROKER_BIN}"
               "${QAXON_QKD_PROVISION_BIN}"
    COMMENT "Building qaxon_core (Rust)"
)

add_library(rmw_qaxon SHARED
    src/dynamic_messages.cpp
    src/event_callbacks.cpp
    src/graph.cpp
    src/guard_condition.cpp
    src/init_shutdown.cpp
    src/misc_stubs.cpp
    src/node.cpp
    src/pubsub.cpp
    src/serialization.cpp
    src/service.cpp
    src/wait.cpp
)
add_dependencies(rmw_qaxon qaxon_core)
target_link_libraries(rmw_qaxon
    "${QAXON_CORE_LIB}"
    OpenSSL::SSL
    OpenSSL::Crypto
    ${CMAKE_DL_LIBS}
    rmw::rmw
    fastcdr
    rosidl_typesupport_fastrtps_cpp::rosidl_typesupport_fastrtps_cpp
    rosidl_typesupport_fastrtps_c::rosidl_typesupport_fastrtps_c
    rosidl_typesupport_c::rosidl_typesupport_c
    rosidl_typesupport_cpp::rosidl_typesupport_cpp
    rosidl_typesupport_introspection_c::rosidl_typesupport_introspection_c
    rosidl_typesupport_introspection_cpp::rosidl_typesupport_introspection_cpp
    rosidl_runtime_c::rosidl_runtime_c
)
target_include_directories(rmw_qaxon
    PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        "$<INSTALL_INTERFACE:include>"
)

install(TARGETS rmw_qaxon
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib
    RUNTIME DESTINATION bin
)
install(PROGRAMS "${QAXON_DAEMON_BIN}" DESTINATION lib)
install(PROGRAMS "${QAXON_BROKER_BIN}" DESTINATION lib)
install(PROGRAMS "${QAXON_QKD_PROVISION_BIN}" DESTINATION lib)
install(FILES resource/qaxon-daemon.service
    DESTINATION share/${PROJECT_NAME}/systemd/user)
install(FILES resource/qaxon-daemon.system.service
    DESTINATION share/${PROJECT_NAME}/systemd/system)
install(DIRECTORY include/ DESTINATION include)

# A normal build installs no SAE identity and is ready for classic mode.
# QKD beta builds explicitly select one of the bundled QuKayDee identities
# with --cmake-args -DQAXON_QKD_ROLE=1 or 2.
set(QAXON_QKD_ROLE "" CACHE STRING "Bundled QKD beta role (empty, 1, or 2)")
set_property(CACHE QAXON_QKD_ROLE PROPERTY STRINGS "" 1 2)
if(QAXON_QKD_ROLE STREQUAL "")
    message(STATUS "Building QAXON without a bundled QKD SAE profile")
elseif(QAXON_QKD_ROLE STREQUAL "1" OR QAXON_QKD_ROLE STREQUAL "2")
    set(QAXON_QKD_BETA_PROFILE_DIR
        "${CMAKE_CURRENT_SOURCE_DIR}/../qkd_beta_profiles/sae-${QAXON_QKD_ROLE}")
    set(QAXON_QKD_BETA_PROFILE_FILES
        "${QAXON_QKD_BETA_PROFILE_DIR}/profile"
        "${QAXON_QKD_BETA_PROFILE_DIR}/account-4624-server-ca-qukaydee-com.crt"
        "${QAXON_QKD_BETA_PROFILE_DIR}/sae-${QAXON_QKD_ROLE}.crt"
        "${QAXON_QKD_BETA_PROFILE_DIR}/sae-${QAXON_QKD_ROLE}.key")
    foreach(QAXON_QKD_BETA_PROFILE_FILE IN LISTS QAXON_QKD_BETA_PROFILE_FILES)
        if(NOT EXISTS "${QAXON_QKD_BETA_PROFILE_FILE}")
            message(FATAL_ERROR
                "Bundled QKD beta profile is incomplete: ${QAXON_QKD_BETA_PROFILE_FILE}")
        endif()
    endforeach()

    message(STATUS
        "Installing bundled QAXON QKD beta profile for SAE ${QAXON_QKD_ROLE}")
    install(
        DIRECTORY "${QAXON_QKD_BETA_PROFILE_DIR}/"
        DESTINATION "share/${PROJECT_NAME}/qkd"
        FILE_PERMISSIONS OWNER_READ OWNER_WRITE
        DIRECTORY_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE
    )
else()
    message(FATAL_ERROR "QAXON_QKD_ROLE must be empty, 1, or 2")
endif()

pluginlib_export_plugin_description_file(rmw_qaxon plugin_description.xml)

ament_package()
