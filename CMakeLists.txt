cmake_minimum_required(VERSION 3.10)

set(CMAKE_TOOLCHAIN_FILE $ENV{PSPDEV}/psp/share/pspdev.cmake)

project(64kformat C)

option(BUILD_TESTS "Build the PSP test programs" OFF)

add_compile_options(-Os -G0 -Wall -Wextra -Wno-unused-parameter)

add_executable(64kformat main.c card.c cfw.c fat32.c hwdetect.c tree.c)
target_link_libraries(64kformat pspsdk pspctrl pspge pspdisplay pspdebug psppower pspexploit)

create_pbp_file(
    TARGET 64kformat
    TITLE "64kformat"
    ICON_PATH NULL
    BACKGROUND_PATH NULL
    PREVIEW_PATH NULL
    BGM_PATH NULL
)

if(BUILD_TESTS)
    add_executable(psp_image tests/psp_image.c card.c fat32.c tree.c)
    create_pbp_file(
        TARGET psp_image
        TITLE "64kformat image test"
        OUTPUT_DIR ${CMAKE_BINARY_DIR}/psp_image_eboot
    )
    add_executable(psp_probe tests/psp_probe.c card.c cfw.c fat32.c hwdetect.c tree.c)
    target_link_libraries(psp_probe pspsdk pspexploit)
    create_pbp_file(
        TARGET psp_probe
        TITLE "64kformat probe"
        OUTPUT_DIR ${CMAKE_BINARY_DIR}/psp_probe_eboot
    )
endif()
