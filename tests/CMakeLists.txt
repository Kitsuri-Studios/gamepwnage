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
	if(name STREQUAL "plthook_lazy" OR name STREQUAL "vftable_names")
		set_tests_properties(gpwn_test_${name} PROPERTIES
			ENVIRONMENT "CC=${CMAKE_C_COMPILER} ${CMAKE_C_FLAGS};CXX=${CMAKE_CXX_COMPILER} ${CMAKE_CXX_FLAGS}")
	endif()
endfunction()

gpwn_module_test(proc SOURCES proc/test_proc.c LIBS pthread)
# qemu-aarch64 itself crashes when threads read /proc/self/maps at the same time
if(CMAKE_CROSSCOMPILING AND CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
	target_compile_definitions(gpwn_test_proc PRIVATE GPWN_TEST_NO_MAPS_RACE=1)
endif()
gpwn_module_test(mem SOURCES mem/test_mem.c)
gpwn_module_test(memscan SOURCES memscan/test_memscan.c)
gpwn_module_test(nop SOURCES nop/test_nop.c)
gpwn_module_test(dynlib SOURCES dynlib/test_dynlib.c)
gpwn_module_test(extras SOURCES extras/test_extras.c)
gpwn_module_test(plthook SOURCES plthook/test_plthook.c NEEDS_HOOKME NO_BUILTIN)
gpwn_module_test(plthook_lazy SOURCES plthook/test_plthook_lazy.c LIBS dl)
gpwn_module_test(vftable SOURCES vftable/test_vftable.c)
gpwn_module_test(vftable_access SOURCES vftable/test_vftable_access.cpp CXX)
gpwn_module_test(vftable_names SOURCES vftable/test_vftable_names.c)
gpwn_module_test(inlinehook SOURCES inlinehook/test_inlinehook.c NEEDS_VICTIMS)
gpwn_module_test(multihook SOURCES multihook/test_multihook.c NEEDS_VICTIMS)
gpwn_module_test(hook_extra SOURCES hook_engine/test_hook_extra.c NEEDS_VICTIMS)
gpwn_module_test(reloc SOURCES reloc/test_reloc.c NEEDS_VICTIMS)
gpwn_module_test(reloc_arm_extra SOURCES reloc/test_reloc_arm_extra.c)
gpwn_module_test(reloc_a64_extra SOURCES reloc/test_reloc_a64_extra.c)
gpwn_module_test(hook86 SOURCES hook86/test_hook86.c)
gpwn_module_test(signal SOURCES signal/test_signal.c)
gpwn_module_test(signal_extra SOURCES signal/test_signal_extra.c)
gpwn_module_test(crash_extra SOURCES crash/test_crash_extra.c)
gpwn_module_test(dynlib_extra SOURCES dynlib/test_dynlib_extra.c)
gpwn_module_test(decode SOURCES decode/test_decode.c)
gpwn_module_test(xref SOURCES xref/test_xref.c)
gpwn_module_test(fnwalk SOURCES fnwalk/test_fnwalk.c)
gpwn_module_test(fnwalk_extra SOURCES fnwalk/test_fnwalk_extra.c)
gpwn_module_test(derive SOURCES derive/test_derive.c)
gpwn_module_test(rules SOURCES derive/test_rules.c)
gpwn_module_test(derive_extra SOURCES derive/test_derive_extra.c LIBS pthread dl)
gpwn_module_test(bugs SOURCES bugs/test_bugs.c)
target_compile_options(gpwn_test_signal PRIVATE -fno-omit-frame-pointer)
target_compile_options(gpwn_test_crash_extra PRIVATE -fno-omit-frame-pointer)
target_link_options(gpwn_test_crash_extra PRIVATE -rdynamic)
target_link_options(gpwn_test_dynlib_extra PRIVATE -rdynamic)

# four .so builds so a hunt that only works on one compiler or one opt level fails
set(GPWN_CF_VICTIM_CPP ${CMAKE_CURRENT_SOURCE_DIR}/derive/victim_cf.cpp)
set(GPWN_CF_VICTIM_ASM ${CMAKE_CURRENT_SOURCE_DIR}/derive/victim_cf_asm.S)
set(GPWN_CF_VICTIM_INC ${CMAKE_CURRENT_SOURCE_DIR}/derive)

set(GPWN_CF_SO_FLAGS
	-shared -fPIC -std=c++17
	-fvisibility=hidden
	-fno-inline -fomit-frame-pointer
	-fno-plt
	-fno-optimize-sibling-calls
	-Wl,-Bsymbolic
	-Wl,-Bsymbolic-functions
	-Wl,-z,noexecstack
	-I${GPWN_CF_VICTIM_INC}
)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64|i686|i386")
	list(APPEND GPWN_CF_SO_FLAGS -fcf-protection=none)
endif()
# add_custom_command does not inherit CMAKE_*_FLAGS_INIT, so i686 needs -m32 here
if(CMAKE_SYSTEM_PROCESSOR MATCHES "i686|i386")
	if(NOT CMAKE_CXX_COMPILER MATCHES "i686")
		list(APPEND GPWN_CF_SO_FLAGS -m32)
	endif()
endif()
if(CMAKE_SYSTEM_PROCESSOR MATCHES "arm" AND NOT CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
	list(APPEND GPWN_CF_SO_FLAGS -mthumb)
endif()

function(gpwn_cf_build_so out_var tag compiler optflag)
	set(_out ${CMAKE_CURRENT_BINARY_DIR}/libgpwn_cf_${tag}.so)
	add_custom_command(
		OUTPUT ${_out}
		COMMAND ${compiler} ${GPWN_CF_SO_FLAGS} ${optflag}
			-o ${_out}
			${GPWN_CF_VICTIM_CPP}
			${GPWN_CF_VICTIM_ASM}
		DEPENDS ${GPWN_CF_VICTIM_CPP} ${GPWN_CF_VICTIM_ASM}
			${GPWN_CF_VICTIM_INC}/victim_cf.hpp
		COMMENT "cf victim ${tag}"
		VERBATIM
	)
	set(${out_var} ${_out} PARENT_SCOPE)
endfunction()

set(GPWN_CF_CXX ${CMAKE_CXX_COMPILER})
find_program(GPWN_CF_CLANG_BIN NAMES clang++)
set(GPWN_CF_HAVE_CLANG 0)
if(GPWN_CF_CLANG_BIN AND NOT CMAKE_CROSSCOMPILING)
	set(GPWN_CF_HAVE_CLANG 1)
endif()

gpwn_cf_build_so(GPWN_CF_SO_GCC_O0 gcc_O0 ${GPWN_CF_CXX} -O0)
gpwn_cf_build_so(GPWN_CF_SO_GCC_O2 gcc_O2 ${GPWN_CF_CXX} -O2)
if(GPWN_CF_HAVE_CLANG)
	gpwn_cf_build_so(GPWN_CF_SO_CLANG_O0 clang_O0 ${GPWN_CF_CLANG_BIN} -O0)
	gpwn_cf_build_so(GPWN_CF_SO_CLANG_O2 clang_O2 ${GPWN_CF_CLANG_BIN} -O2)
else()
	# no clang / cross: reuse cxx builds so matrix still runs
	set(GPWN_CF_SO_CLANG_O0 ${GPWN_CF_SO_GCC_O0})
	set(GPWN_CF_SO_CLANG_O2 ${GPWN_CF_SO_GCC_O2})
endif()

add_custom_target(gpwn_cf_victims DEPENDS
	${GPWN_CF_SO_GCC_O0}
	${GPWN_CF_SO_GCC_O2}
	${GPWN_CF_SO_CLANG_O0}
	${GPWN_CF_SO_CLANG_O2}
)

gpwn_module_test(derive_hunt
	CXX
	SOURCES derive/test_derive_hunt.cpp
)
set_target_properties(gpwn_test_derive_hunt PROPERTIES
	CXX_STANDARD 20
	CXX_STANDARD_REQUIRED ON
)
add_dependencies(gpwn_test_derive_hunt gpwn_cf_victims)
target_include_directories(gpwn_test_derive_hunt PRIVATE
	${CMAKE_CURRENT_SOURCE_DIR}/derive
)
target_compile_definitions(gpwn_test_derive_hunt PRIVATE
	GPWN_CF_SO_GCC_O0=\"${GPWN_CF_SO_GCC_O0}\"
	GPWN_CF_SO_GCC_O2=\"${GPWN_CF_SO_GCC_O2}\"
	GPWN_CF_SO_CLANG_O0=\"${GPWN_CF_SO_CLANG_O0}\"
	GPWN_CF_SO_CLANG_O2=\"${GPWN_CF_SO_CLANG_O2}\"
)
target_compile_options(gpwn_test_derive_hunt PRIVATE -fno-omit-frame-pointer)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
	target_link_libraries(gpwn_test_derive_hunt PRIVATE dl)
	set_target_properties(gpwn_test_derive_hunt PROPERTIES
		BUILD_RPATH ${CMAKE_CURRENT_BINARY_DIR}
		INSTALL_RPATH ${CMAKE_CURRENT_BINARY_DIR}
	)
endif()
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64|i686|i386")
	target_compile_options(gpwn_test_derive_hunt PRIVATE -fcf-protection=none)
endif()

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

if(NOT CMAKE_CROSSCOMPILING AND NOT GAMEPWNAGE_SANITIZE AND NOT GAMEPWNAGE_TSAN AND NOT GAMEPWNAGE_UBSAN)
	add_test(NAME gpwn_install_consumer
		COMMAND ${CMAKE_COMMAND}
			-DGPWN_BIN=${CMAKE_BINARY_DIR}
			-DGPWN_SRC=${CMAKE_SOURCE_DIR}
			-DGPWN_WORK=${CMAKE_CURRENT_BINARY_DIR}/install-test
			-P ${CMAKE_CURRENT_SOURCE_DIR}/install/run_install.cmake)
endif()
