cmake_minimum_required(VERSION 3.20)
project(gpwn_consumer C)

find_package(gamepwnage REQUIRED)

add_executable(gpwn_consumer main.c)
target_link_libraries(gpwn_consumer PRIVATE gamepwnage::gamepwnage)
