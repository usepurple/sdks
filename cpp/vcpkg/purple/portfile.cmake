# vcpkg overlay port for purple's C++ SDK, built from this folder of the purple SDKs:
#   vcpkg install purple --overlay-ports=path/to/sdks/cpp/vcpkg
set(SOURCE_PATH "${CMAKE_CURRENT_LIST_DIR}/../..")
vcpkg_cmake_configure(SOURCE_PATH "${SOURCE_PATH}" OPTIONS -DPURPLE_BUILD_TESTS=OFF "-DPURPLE_C_DIR=${SOURCE_PATH}/../c")
vcpkg_cmake_install()
vcpkg_cmake_config_fixup(PACKAGE_NAME purple CONFIG_PATH lib/cmake/purple)
file(REMOVE_RECURSE "${CURRENT_PACKAGES_DIR}/debug/include")
vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/../LICENSE")
