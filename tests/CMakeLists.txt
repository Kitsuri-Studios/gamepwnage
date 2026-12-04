include(CTest)
include(${CMAKE_SOURCE_DIR}/Tester/cmake/GpwnQemu.cmake)

set(GPWN_TESTER_INC ${CMAKE_SOURCE_DIR}/Tester/include)
set(GPWN_VICTIMS_DIR ${CMAKE_CURRENT_SOURCE_DIR}/victims)

enable_language(ASM)

add_library(gpwn_victims STATIC
	${GPWN_VICTIMS_DIR}/victim.c
)
target_include_directories(gpwn_victims PUBLIC ${GPWN_VICTIMS_DIR})
target_link_libraries(gpwn_victims PUBLIC gamepwnage)
# i386 PIC get_pc_thunk+GOTPC breaks naive steal; keep victims non-PIC there
if(CMAKE_SYSTEM_PROCESSOR MATCHES "i686|i386")
	set_target_properties(gpwn_victims PROPERTIES POSITION_INDEPENDENT_CODE OFF)
	target_compile_options(gpwn_victims PRIVATE -fno-pic -fno-pie)
else()
	set_target_properties(gpwn_victims PROPERTIES POSITION_INDEPENDENT_CODE ON)
endif()

if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
	target_sources(gpwn_victims PRIVATE ${GPWN_VICTIMS_DIR}/victim_a64.S)
endif()

if(CMAKE_SYSTEM_PROCESSOR MATCHES "arm" AND NOT CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
	target_compile_options(gpwn_victims PRIVATE -mthumb)
	target_compile_definitions(gpwn_victims PUBLIC GPWN_TEST_THUMB=1)
endif()

add_library(hookme SHARED hookme/hookme.c)
set_target_properties(hookme PROPERTIES
	POSITION_INDEPENDENT_CODE ON
	LIBRARY_OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
	RUNTIME_OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)

function(gpwn_module_test name)
	cmake_parse_arguments(GMT "CXX;NEEDS_VICTIMS;NEEDS_HOOKME;NO_BUILTIN" "" "SOURCES;LIBS" ${ARGN})
	add_executable(gpwn_test_${name} ${GMT_SOURCES})
	target_include_directories(gpwn_test_${name} PRIVATE
		${GPWN_TESTER_INC}
		${GPWN_VICTIMS_DIR}
		${CMAKE_CURRENT_SOURCE_DIR}
	)
	target_link_libraries(gpwn_test_${name} PRIVATE gamepwnage ${GMT_LIBS})
	if(GMT_NEEDS_VICTIMS)
		target_link_libraries(gpwn_test_${name} PRIVATE gpwn_victims)
	endif()
	if(GMT_NEEDS_HOOKME)
		target_link_libraries(gpwn_test_${name} PRIVATE hookme)
		if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
			target_link_libraries(gpwn_test_${name} PRIVATE dl)
			set_target_properties(gpwn_test_${name} PROPERTIES
				BUILD_RPATH ${CMAKE_CURRENT_BINARY_DIR}
				INSTALL_RPATH ${CMAKE_CURRENT_BINARY_DIR}
			)
		endif()
	endif()
	if(GMT_NO_BUILTIN)
		target_compile_options(gpwn_test_${name} PRIVATE -fno-builtin)
	endif()
	if(GMT_CXX)
		set_target_properties(gpwn_test_${name} PROPERTIES
			CXX_STANDARD 17
			CXX_STANDARD_REQUIRED ON
		)
	endif()
	if(CMAKE_SYSTEM_PROCESSOR MATCHES "arm" AND NOT CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
		target_compile_options(gpwn_test_${name} PRIVATE -mthumb)
		target_compile_definitions(gpwn_test_${name} PRIVATE GPWN_TEST_THUMB=1)
	endif()
	if(CMAKE_SYSTEM_PROCESSOR MATCHES "i686|i386")
		target_compile_options(gpwn_test_${name} PRIVATE -fno-pic -fno-pie)
		target_link_options(gpwn_test_${name} PRIVATE -no-pie)
	endif()
	gpwn_add_qemu_test(gpwn_test_${name} gpwn_test_${name})
endfunction()

gpwn_module_test(proc SOURCES proc/test_proc.c)
gpwn_module_test(mem SOURCES mem/test_mem.c)
gpwn_module_test(memscan SOURCES memscan/test_memscan.c)
gpwn_module_test(nop SOURCES nop/test_nop.c)
gpwn_module_test(dynlib SOURCES dynlib/test_dynlib.c)
gpwn_module_test(extras SOURCES extras/test_extras.c)
gpwn_module_test(plthook SOURCES plthook/test_plthook.c NEEDS_HOOKME NO_BUILTIN)
gpwn_module_test(vftable SOURCES vftable/test_vftable.c)
gpwn_module_test(inlinehook SOURCES inlinehook/test_inlinehook.c NEEDS_VICTIMS)
gpwn_module_test(multihook SOURCES multihook/test_multihook.c NEEDS_VICTIMS)
gpwn_module_test(reloc SOURCES reloc/test_reloc.c NEEDS_VICTIMS)
gpwn_module_test(hook86 SOURCES hook86/test_hook86.c)
gpwn_module_test(signal SOURCES signal/test_signal.c)
target_compile_options(gpwn_test_signal PRIVATE -fno-omit-frame-pointer)

add_library(gpwn_hard_victims STATIC
	hard/victim_hard.cpp
	hard/victim_nasty.cpp
	hard/victim_nasty_asm.cpp
)
target_include_directories(gpwn_hard_victims PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/hard)
target_compile_options(gpwn_hard_victims PRIVATE -O3 -fno-inline-functions)
set_target_properties(gpwn_hard_victims PROPERTIES
	CXX_STANDARD 17
	CXX_STANDARD_REQUIRED ON
)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64|i686|i386")
	target_compile_options(gpwn_hard_victims PRIVATE
		-march=x86-64 -mtune=generic -fcf-protection=none)
endif()
if(CMAKE_SYSTEM_PROCESSOR MATCHES "i686|i386")
	set_target_properties(gpwn_hard_victims PROPERTIES POSITION_INDEPENDENT_CODE OFF)
	target_compile_options(gpwn_hard_victims PRIVATE -fno-pic -fno-pie)
else()
	set_target_properties(gpwn_hard_victims PROPERTIES POSITION_INDEPENDENT_CODE ON)
endif()
if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
	target_sources(gpwn_hard_victims PRIVATE hard/victim_a64_nasty.S)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "arm")
	target_sources(gpwn_hard_victims PRIVATE hard/victim_arm_nasty.S)
	set_source_files_properties(hard/victim_arm_nasty.S PROPERTIES COMPILE_FLAGS "-mthumb")
endif()
if(CMAKE_SYSTEM_PROCESSOR MATCHES "arm" AND NOT CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
	target_compile_options(gpwn_hard_victims PRIVATE -mthumb)
endif()

gpwn_module_test(hard
	CXX
	SOURCES hard/test_hard.cpp
	LIBS gpwn_hard_victims
)
target_compile_options(gpwn_test_hard PRIVATE -O0)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64|i686|i386")
	target_compile_options(gpwn_test_hard PRIVATE -fcf-protection=none)
endif()
target_include_directories(gpwn_test_hard PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/hard)
