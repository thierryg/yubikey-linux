# CMake front end for distributions/CI that drive builds with CMake/CTest.
# The project is pure Python: CMake installs the tree and wraps tests/docs.
#   cmake -S . -B build && cmake --build build && ctest --test-dir build
#   cmake --build build --target docs
#   sudo cmake --install build        (prefer scripts/install.sh for a full setup)
cmake_minimum_required(VERSION 3.16)
project(yubikey-linux VERSION 1.0.0 LANGUAGES NONE)

find_package(Python3 3.8 REQUIRED COMPONENTS Interpreter)
include(GNUInstallDirs)
enable_testing()

set(YKL_PREFIX "/opt/yubikey-linux" CACHE PATH "Installation directory of the application")
set(ENV_PY "PYTHONPATH=${CMAKE_SOURCE_DIR}/src;PYTHONDONTWRITEBYTECODE=1")

add_test(NAME unit
         COMMAND ${Python3_EXECUTABLE} -B -m pytest -q -p no:cacheprovider ${CMAKE_SOURCE_DIR}/tests/unit
         WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
add_test(NAME cli-version COMMAND ${Python3_EXECUTABLE} -B -m yubikey_linux --version)
add_test(NAME cli-udev-render COMMAND ${Python3_EXECUTABLE} -B -m yubikey_linux udev render)
add_test(NAME deps-packages-all-families
         COMMAND sh -c "for f in debian fedora rhel gentoo; do ${Python3_EXECUTABLE} -B -m yubikey_linux deps packages --family $f >/dev/null || exit 1; done")
set_tests_properties(unit cli-version cli-udev-render deps-packages-all-families PROPERTIES ENVIRONMENT "${ENV_PY}")

add_custom_target(docs
  COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_SOURCE_DIR}/docs/tools/md2pdf.py ${CMAKE_SOURCE_DIR}/docs/architecture
  COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_SOURCE_DIR}/docs/tools/md2pdf.py ${CMAKE_SOURCE_DIR}/docs/bible
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
  COMMENT "Building architecture and bible PDFs")
add_custom_target(docker-test COMMAND ${CMAKE_SOURCE_DIR}/tests/docker/run.sh USES_TERMINAL)

install(DIRECTORY src/yubikey_linux DESTINATION ${YKL_PREFIX}/lib
        PATTERN "__pycache__" EXCLUDE PATTERN "*.pyc" EXCLUDE)
install(PROGRAMS scripts/install.sh scripts/uninstall.sh DESTINATION ${YKL_PREFIX}/scripts)
install(FILES data/desktop/yubikey-linux.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
install(FILES data/icons/yubikey-linux.svg DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps)
install(FILES data/polkit/org.yubikey-linux.policy DESTINATION ${CMAKE_INSTALL_DATADIR}/polkit-1/actions)
