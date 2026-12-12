if(NOT DEFINED GPWN_BIN OR NOT DEFINED GPWN_SRC OR NOT DEFINED GPWN_WORK)
	message(FATAL_ERROR "missing install test paths")
endif()

file(REMOVE_RECURSE "${GPWN_WORK}")
set(prefix "${GPWN_WORK}/prefix")
set(build "${GPWN_WORK}/consumer")

execute_process(
	COMMAND "${CMAKE_COMMAND}" --install "${GPWN_BIN}" --prefix "${prefix}"
	RESULT_VARIABLE rc)
if(rc)
	message(FATAL_ERROR "install failed: ${rc}")
endif()

execute_process(
	COMMAND "${CMAKE_COMMAND}" -S "${GPWN_SRC}/tests/install/consumer"
		-B "${build}" -Dgamepwnage_DIR=${prefix}/lib/cmake/gamepwnage
	RESULT_VARIABLE rc)
if(rc)
	message(FATAL_ERROR "consumer configure failed: ${rc}")
endif()

execute_process(
	COMMAND "${CMAKE_COMMAND}" --build "${build}"
	RESULT_VARIABLE rc)
if(rc)
	message(FATAL_ERROR "consumer build failed: ${rc}")
endif()

execute_process(
	COMMAND "${build}/gpwn_consumer"
	RESULT_VARIABLE rc)
if(rc)
	message(FATAL_ERROR "consumer run failed: ${rc}")
endif()
