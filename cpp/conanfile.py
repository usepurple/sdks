# Conan package for purple's C++ SDK (and the C library it wraps).
#   conan create .                      (from the cpp folder)
# then in your conanfile: requires = "purple/1.3.0", and in CMake: find_package(purple CONFIG REQUIRED).
import os
from conan import ConanFile
from conan.tools.cmake import CMake, CMakeToolchain, CMakeDeps, cmake_layout
from conan.tools.files import copy


class PurpleConan(ConanFile):
    name = "purple"
    version = "1.3.0"
    license = "MIT"
    url = "https://usepurple.dev/sdks/cpp"
    description = "purple licensing for C and C++ apps: activation, signed offline checks, trials, floating seats and updates."
    settings = "os", "compiler", "build_type", "arch"
    options = {"fPIC": [True, False]}
    default_options = {"fPIC": True}
    requires = "libcurl/[>=8.0 <9]"

    def export_sources(self):
        copy(self, "CMakeLists.txt", self.recipe_folder, self.export_sources_folder)
        copy(self, "cmake/*", self.recipe_folder, self.export_sources_folder)
        copy(self, "include/*", self.recipe_folder, self.export_sources_folder)
        c = os.path.join(self.recipe_folder, "..", "c")
        for pattern in ("include/*", "src/*.c", "src/*.h", "vendor/*"):
            copy(self, pattern, c, os.path.join(self.export_sources_folder, "c"))

    def layout(self):
        cmake_layout(self)

    def generate(self):
        tc = CMakeToolchain(self)
        tc.variables["PURPLE_C_DIR"] = os.path.join(self.source_folder, "c").replace("\\", "/")
        tc.variables["PURPLE_BUILD_TESTS"] = False
        tc.generate()
        CMakeDeps(self).generate()

    def build(self):
        cmake = CMake(self)
        cmake.configure()
        cmake.build()

    def package(self):
        CMake(self).install()

    def package_info(self):
        self.cpp_info.set_property("cmake_file_name", "purple")
        self.cpp_info.set_property("cmake_target_name", "purple::purple")
        self.cpp_info.libs = ["purple"]
        if self.settings.os == "Macos":
            self.cpp_info.frameworks = ["IOKit", "CoreFoundation", "CFNetwork", "Security"]
        elif self.settings.os == "Windows":
            self.cpp_info.system_libs = ["advapi32"]
