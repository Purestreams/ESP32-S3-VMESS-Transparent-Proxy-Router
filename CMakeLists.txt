cmake_minimum_required(VERSION 3.16)
# Checked-in defaults live in configs/. A profile build sets SDKCONFIG_DEFAULTS itself.
if(NOT DEFINED SDKCONFIG_DEFAULTS AND "$ENV{SDKCONFIG_DEFAULTS}" STREQUAL "")
    set(SDKCONFIG_DEFAULTS "${CMAKE_CURRENT_LIST_DIR}/configs/sdkconfig.defaults")
endif()
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(esp32_transparent_proxy)

# Insert the IP input hook into ESP-IDF's own lwIP build.
idf_component_get_property(lwip_lib lwip COMPONENT_LIB)
target_compile_options(${lwip_lib} PRIVATE "-I${PROJECT_DIR}/main")
target_compile_definitions(${lwip_lib} PRIVATE "ESP_IDF_LWIP_HOOK_FILENAME=\"lwip_hooks.h\"" "SNTP_CHECK_RESPONSE=2")
include(${PROJECT_DIR}/cmake/lwip_patches.cmake)
if(CONFIG_PROXY_TEST_LOCAL_SNTP)
    target_compile_definitions(${lwip_lib} PRIVATE "SNTP_PORT=19123")
endif()
