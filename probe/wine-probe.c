/*
 * Wine Devices. Only enumerate the requested names and present HID interfaces.
 * No CreateFile on devices, no HID reports, no serial traffic, no volume writes.
 * Protocol on stdout per argument: "WD1 <target> OK <value>" or "... ERR <code>".
 * Keep raw device identifiers and system paths out of the protocol.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setupapi.h>
#include <hidsdi.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int is_port(const char *arg)
{
    if (strncmp(arg, "COM", 3) && strncmp(arg, "LPT", 3)) return 0;
    const char *n = arg + 3;
    if (*n < '1' || *n > '9' || strlen(n) > 3) return 0;
    unsigned number = 0;
    for (; *n; ++n) {
        if (*n < '0' || *n > '9') return 0;
        number = number * 10 + (*n - '0');
    }
    return number <= 255;
}

static int is_hid(const char *arg)
{
    if (strlen(arg) != 13 || strncmp(arg, "HID:", 4) || arg[8] != ':') return 0;
    for (int i = 4; i < 13; ++i)
        if (i != 8 && !strchr("0123456789ABCDEF", arg[i])) return 0;
    return 1;
}

static DWORD port_present(const char *arg, DWORD *value)
{
    WCHAR name[7] = {0}, target[4096];
    for (int i = 0; arg[i]; ++i) name[i] = arg[i];
    if (QueryDosDeviceW(name, target, ARRAYSIZE(target))) {
        *value = 1;
        return ERROR_SUCCESS;
    }
    DWORD error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return ERROR_SUCCESS;
    return error ? error : ERROR_GEN_FAILURE;
}

/* Match hardware IDs, not the opaque device path. Count each interface once. */
static int matches(const WCHAR *ids, const WCHAR *pattern)
{
    for (const WCHAR *s = ids; *s; s += wcslen(s) + 1) {
        const WCHAR *id = wcschr(s, L'\\');
        if (!id) continue;
        ++id;
        if (!_wcsnicmp(id, pattern, 17) && (!id[17] || id[17] == L'&')) return 1;
    }
    return 0;
}

static DWORD count_hid(const char *arg, DWORD *value)
{
    WCHAR pattern[] = L"VID_0000&PID_0000";
    for (int i = 0; i < 4; i++) {
        pattern[4+i] = arg[4+i];
        pattern[13+i] = arg[9+i];
    }
    GUID guid;
    HidD_GetHidGuid(&guid);
    HDEVINFO devices = SetupDiGetClassDevsW(&guid, NULL, NULL,
                                             DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (devices == INVALID_HANDLE_VALUE) return GetLastError();
    DWORD error = ERROR_SUCCESS;
    for (DWORD i = 0; ; ++i) {
        SP_DEVICE_INTERFACE_DATA iface = {0};
        SP_DEVINFO_DATA info = {0};
        iface.cbSize = sizeof(iface);
        info.cbSize = sizeof(info);
        if (!SetupDiEnumDeviceInterfaces(devices, NULL, &guid, i, &iface)) {
            error = GetLastError();
            if (error == ERROR_NO_MORE_ITEMS) error = ERROR_SUCCESS;
            break;
        }
        if (i >= 4096) { error = ERROR_MORE_DATA; break; }
        /* Request the devnode and discard the path. Supplying the detail buffer
         * also works with runners that omit the devnode on insufficient buffer. */
        union { SP_DEVICE_INTERFACE_DETAIL_DATA_W detail; BYTE bytes[8192]; } path;
        path.detail.cbSize = sizeof(path.detail);
        if (!SetupDiGetDeviceInterfaceDetailW(devices, &iface, &path.detail,
                                               sizeof(path), NULL, &info)) {
            error = GetLastError();
            break;
        }
        DWORD type = 0, size = 0;
        WCHAR ids[8194] = {0};
        if (!SetupDiGetDeviceRegistryPropertyW(devices, &info, SPDRP_HARDWAREID, &type,
                                                (PBYTE)ids, sizeof(ids)-2*sizeof(WCHAR), &size)) {
            error = GetLastError();
            break;
        }
        if (type != REG_MULTI_SZ || size < 2*sizeof(WCHAR) || size % sizeof(WCHAR)) {
            error = ERROR_INVALID_DATA;
            break;
        }
        if (matches(ids, pattern)) (*value)++;
    }
    SetupDiDestroyDeviceInfoList(devices);
    return error;
}

int main(int argc, char **argv)
{
    if (argc < 2 || argc > 33) return 2;
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        DWORD value = 0, error = ERROR_SUCCESS;
        if (strlen(arg) == 2 && arg[0] >= 'A' && arg[0] <= 'Z' && arg[1] == ':') {
            WCHAR root[] = L"C:\\";
            root[0] = arg[0];
            value = GetDriveTypeW(root);
        } else if (is_port(arg)) {
            error = port_present(arg, &value);
        } else if (is_hid(arg)) {
            error = count_hid(arg, &value);
        } else {
            return 2;
        }
        if (printf("WD1 %s %s %lu\n", arg, error ? "ERR" : "OK", error ? error : value) < 0)
            return 3;
    }
    return fflush(stdout) == 0 ? 0 : 3;
}
