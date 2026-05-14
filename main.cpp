#include <iostream>
#include <windows.h>
#include <memory>
#include "IatHook.hpp"

using msgbox_t = int(WINAPI*)(HWND, LPCSTR, LPCSTR, UINT);
std::unique_ptr<hook::iat_hook> g_hook;

int WINAPI hooked_msgbox(HWND hwnd, LPCSTR text, LPCSTR caption, UINT type) {
    std::cout << "hook hit\n";
    std::cout << "orig txt " << text << "\n";
    
    auto orig = g_hook->get_original<msgbox_t>();
    return orig(hwnd, "hooked by reverser", "pwned", type);
}

int main() {
    std::cout << "init hook eng\n";

    g_hook = std::make_unique<hook::iat_hook>("user32.dll", "MessageBoxA", reinterpret_cast<void*>(hooked_msgbox));
    
    if (g_hook->apply()) {
        std::cout << "hook app\n";
    } else {
        std::cout << "hook err\n";
        return 1;
    }

    MessageBoxA(nullptr, "hello orig", "test", MB_OK);

    g_hook->restore();
    std::cout << "hook rest\n";

    MessageBoxA(nullptr, "hello rest", "test", MB_OK);

    return 0;
}
