cmake_minimum_required(VERSION 3.15)
project(ApiHookingEngine LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(hook_engine main.cpp IatHook.cpp IatHook.hpp)
target_link_libraries(hook_engine user32)
