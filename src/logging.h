#pragma once

#include <windows.h>
#include <cstdarg>
#include <cstdio>

inline SRWLOCK g_logLock = SRWLOCK_INIT;

inline void Log(const char* module, const char* format, ...) {
    const DWORD lastError = GetLastError();
    AcquireSRWLockExclusive(&g_logLock);

    SYSTEMTIME now{};
    GetLocalTime(&now);
    char prefix[96];
    sprintf_s(prefix, "[%04u-%02u-%02u %02u:%02u:%02u.%03u] [%s] [tid=%lu] ",
              now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute,
              now.wSecond, now.wMilliseconds, module, GetCurrentThreadId());

    FILE* file = nullptr;
    fopen_s(&file, "mhyemu.log", "a");
    va_list args;
    va_start(args, format);
    if (file) {
        va_list copy;
        va_copy(copy, args);
        fputs(prefix, file);
        vfprintf(file, format, copy);
        fputc('\n', file);
        va_end(copy);
        fclose(file);
    }
    fputs(prefix, stdout);
    vfprintf(stdout, format, args);
    fputc('\n', stdout);
    fflush(stdout);
    va_end(args);

    ReleaseSRWLockExclusive(&g_logLock);
    SetLastError(lastError);
}
