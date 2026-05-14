#pragma once
#include <windows.h>
#include <cstdint>

namespace hook {
    class iat_hook {
        void* original_func_;
        void* hooked_func_;
        const char* module_name_;
        const char* func_name_;

    public:
        iat_hook(const char* module_name, const char* func_name, void* hooked_func);
        ~iat_hook();

        bool apply();
        bool restore();

        template<typename T>
        T get_original() const { return reinterpret_cast<T>(original_func_); }
    };
}
