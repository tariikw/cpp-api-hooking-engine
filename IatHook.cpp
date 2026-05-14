#include "IatHook.hpp"
#include <stdexcept>

namespace hook {
    iat_hook::iat_hook(const char* mod, const char* func, void* hooked)
        : module_name_(mod), func_name_(func), hooked_func_(hooked), original_func_(nullptr) {}

    iat_hook::~iat_hook() { restore(); }

    bool iat_hook::apply() {
        HMODULE base = GetModuleHandleA(nullptr);
        if (!base) return false;

        PIMAGE_DOS_HEADER dos_hdr = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
        if (dos_hdr->e_magic != IMAGE_DOS_SIGNATURE) return false;

        PIMAGE_NT_HEADERS nt_hdr = reinterpret_cast<PIMAGE_NT_HEADERS>(
            reinterpret_cast<uint8_t*>(base) + dos_hdr->e_lfanew);

        if (nt_hdr->Signature != IMAGE_NT_SIGNATURE) return false;

        IMAGE_DATA_DIRECTORY imp_dir = nt_hdr->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (!imp_dir.VirtualAddress) return false;

        PIMAGE_IMPORT_DESCRIPTOR imp_desc = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(
            reinterpret_cast<uint8_t*>(base) + imp_dir.VirtualAddress);

        while (imp_desc->Name) {
            const char* name = reinterpret_cast<const char*>(
                reinterpret_cast<uint8_t*>(base) + imp_desc->Name);

            if (_stricmp(name, module_name_) == 0) {
                PIMAGE_THUNK_DATA orig_thunk = reinterpret_cast<PIMAGE_THUNK_DATA>(
                    reinterpret_cast<uint8_t*>(base) + imp_desc->OriginalFirstThunk);
                PIMAGE_THUNK_DATA thunk = reinterpret_cast<PIMAGE_THUNK_DATA>(
                    reinterpret_cast<uint8_t*>(base) + imp_desc->FirstThunk);

                while (orig_thunk->u1.AddressOfData) {
                    if (IMAGE_SNAP_BY_ORDINAL(orig_thunk->u1.Ordinal)) {
                        orig_thunk++; thunk++; continue;
                    }

                    PIMAGE_IMPORT_BY_NAME imp_name = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(
                        reinterpret_cast<uint8_t*>(base) + orig_thunk->u1.AddressOfData);

                    if (_stricmp(imp_name->Name, func_name_) == 0) {
                        original_func_ = reinterpret_cast<void*>(thunk->u1.Function);

                        DWORD old_prot;
                        VirtualProtect(&thunk->u1.Function, sizeof(void*), PAGE_READWRITE, &old_prot);
                        thunk->u1.Function = reinterpret_cast<uintptr_t>(hooked_func_);
                        VirtualProtect(&thunk->u1.Function, sizeof(void*), old_prot, &old_prot);

                        return true;
                    }
                    orig_thunk++; thunk++;
                }
            }
            imp_desc++;
        }
        return false;
    }

    bool iat_hook::restore() {
        if (!original_func_) return false;

        HMODULE base = GetModuleHandleA(nullptr);
        PIMAGE_DOS_HEADER dos_hdr = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
        PIMAGE_NT_HEADERS nt_hdr = reinterpret_cast<PIMAGE_NT_HEADERS>(
            reinterpret_cast<uint8_t*>(base) + dos_hdr->e_lfanew);
        IMAGE_DATA_DIRECTORY imp_dir = nt_hdr->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        PIMAGE_IMPORT_DESCRIPTOR imp_desc = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(
            reinterpret_cast<uint8_t*>(base) + imp_dir.VirtualAddress);

        while (imp_desc->Name) {
            const char* name = reinterpret_cast<const char*>(
                reinterpret_cast<uint8_t*>(base) + imp_desc->Name);
            if (_stricmp(name, module_name_) == 0) {
                PIMAGE_THUNK_DATA orig_thunk = reinterpret_cast<PIMAGE_THUNK_DATA>(
                    reinterpret_cast<uint8_t*>(base) + imp_desc->OriginalFirstThunk);
                PIMAGE_THUNK_DATA thunk = reinterpret_cast<PIMAGE_THUNK_DATA>(
                    reinterpret_cast<uint8_t*>(base) + imp_desc->FirstThunk);

                while (orig_thunk->u1.AddressOfData) {
                    if (IMAGE_SNAP_BY_ORDINAL(orig_thunk->u1.Ordinal)) {
                        orig_thunk++; thunk++; continue;
                    }

                    PIMAGE_IMPORT_BY_NAME imp_name = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(
                        reinterpret_cast<uint8_t*>(base) + orig_thunk->u1.AddressOfData);

                    if (_stricmp(imp_name->Name, func_name_) == 0) {
                        DWORD old_prot;
                        VirtualProtect(&thunk->u1.Function, sizeof(void*), PAGE_READWRITE, &old_prot);
                        thunk->u1.Function = reinterpret_cast<uintptr_t>(original_func_);
                        VirtualProtect(&thunk->u1.Function, sizeof(void*), old_prot, &old_prot);
                        original_func_ = nullptr;
                        return true;
                    }
                    orig_thunk++; thunk++;
                }
            }
            imp_desc++;
        }
        return false;
    }
}
