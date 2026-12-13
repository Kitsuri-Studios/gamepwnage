# cross armv7hf (thumb tests)
# Arch: paru -S arm-gnu-toolchain-arm-none-linux-gnueabihf-bin
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR arm)

set(CMAKE_C_COMPILER arm-linux-gnueabihf-gcc)
set(CMAKE_CXX_COMPILER arm-linux-gnueabihf-g++)

set(CMAKE_C_FLAGS_INIT "-march=armv7-a -mfpu=neon -mfloat-abi=hard")
set(CMAKE_CXX_FLAGS_INIT "-march=armv7-a -mfpu=neon -mfloat-abi=hard")

if(EXISTS /usr/arm-none-linux-gnueabihf/libc)
    set(CMAKE_FIND_ROOT_PATH /usr/arm-none-linux-gnueabihf/libc)
elseif(EXISTS /usr/arm-linux-gnueabihf)
    set(CMAKE_FIND_ROOT_PATH /usr/arm-linux-gnueabihf)
endif()
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)

set(GPWN_QEMU_EMULATOR "qemu-arm-static" CACHE STRING "qemu user emulator")
if(EXISTS /usr/arm-none-linux-gnueabihf/libc)
    set(GPWN_QEMU_SYSROOT /usr/arm-none-linux-gnueabihf/libc CACHE PATH "")
elseif(EXISTS /usr/arm-linux-gnueabihf)
    set(GPWN_QEMU_SYSROOT /usr/arm-linux-gnueabihf CACHE PATH "")
endif()
