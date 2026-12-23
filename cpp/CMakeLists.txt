# purple for C++17. Builds purple's C library and installs it with the C++ header, as one CMake package:
#
#     find_package(purple CONFIG REQUIRED)
#     target_link_libraries(my_app PRIVATE purple::purple)
#
# Or without installing: add_subdirectory(path/to/purple/sdks/cpp) and link purple::purple the same way.
cmake_minimum_required(VERSION 3.16)
project(purple VERSION 1.3.1 LANGUAGES C CXX)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  set(_purple_top ON)
else()
  set(_purple_top OFF)
endif()
option(PURPLE_BUILD_TESTS "Build purple's C++ tests" ${_purple_top})
set(PURPLE_C_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../c" CACHE PATH "purple's C library")

find_package(CURL REQUIRED)
add_library(purple
  ${PURPLE_C_DIR}/src/purple.c ${PURPLE_C_DIR}/src/purple_util.c ${PURPLE_C_DIR}/vendor/monocypher/monocypher.c)
add_library(purple::purple ALIAS purple)
set_target_properties(purple PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
target_compile_features(purple INTERFACE cxx_std_17)
target_include_directories(purple PUBLIC
  $<BUILD_INTERFACE:${PURPLE_C_DIR}/include> $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
target_link_libraries(purple PUBLIC CURL::libcurl)
if(APPLE)
  target_link_libraries(purple PUBLIC "-framework IOKit" "-framework CoreFoundation" "-framework CFNetwork" "-framework Security")
elseif(WIN32)
  target_link_libraries(purple PUBLIC advapi32)
endif()

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
install(TARGETS purple EXPORT purpleTargets ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR} LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(FILES ${PURPLE_C_DIR}/include/purple.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY include/purple DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT purpleTargets NAMESPACE purple:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/purple)
configure_package_config_file(cmake/purpleConfig.cmake.in ${CMAKE_CURRENT_BINARY_DIR}/purpleConfig.cmake INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/purple)
write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/purpleConfigVersion.cmake COMPATIBILITY SameMajorVersion)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/purpleConfig.cmake ${CMAKE_CURRENT_BINARY_DIR}/purpleConfigVersion.cmake DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/purple)

if(PURPLE_BUILD_TESTS)
  enable_testing()
  add_executable(purple_cpp_test test/test_purple.cpp)
  set_target_properties(purple_cpp_test PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
  target_link_libraries(purple_cpp_test PRIVATE purple::purple)
  if(APPLE)
    add_custom_command(TARGET purple_cpp_test POST_BUILD COMMAND codesign --force --sign - $<TARGET_FILE:purple_cpp_test>)
  endif()
  add_test(NAME purple_cpp_test COMMAND purple_cpp_test ${CMAKE_CURRENT_SOURCE_DIR}/../testdata)
endif()
