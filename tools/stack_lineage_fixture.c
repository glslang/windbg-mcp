#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static volatile uintptr_t observed;

DWORD synthetic_case(void);

__declspec(noinline) DWORD stack_lineage_stop(uintptr_t marker) {
    observed ^= marker;
    __debugbreak();
    return (DWORD)observed;
}

__declspec(noinline) static DWORD nested_inner(uintptr_t marker) {
    return stack_lineage_stop(marker + 1) + 1;
}

__declspec(noinline) static DWORD nested_middle(uintptr_t marker) {
    return nested_inner(marker + 1) + 1;
}

__declspec(noinline) static DWORD nested_outer(void) {
    return nested_middle(0x1000) + 1;
}

__declspec(noinline) static DWORD tail_target(uintptr_t marker) {
    return stack_lineage_stop(marker);
}

__declspec(noinline) static DWORD tail_entry(void) {
    return tail_target(0x2000);
}

__declspec(noinline) static DWORD seh_case(void) {
    __try {
        RaiseException(0xe0421001, 0, 0, NULL);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return stack_lineage_stop(0x3000);
    }
    return ERROR_UNHANDLED_EXCEPTION;
}

static VOID CALLBACK work_callback(PTP_CALLBACK_INSTANCE instance, PVOID context, PTP_WORK work) {
    UNREFERENCED_PARAMETER(instance);
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(work);
    observed = stack_lineage_stop(0x4000);
}

__declspec(noinline) static DWORD threadpool_case(void) {
    PTP_WORK work = CreateThreadpoolWork(work_callback, NULL, NULL);
    if (work == NULL) {
        return GetLastError();
    }
    SubmitThreadpoolWork(work);
    WaitForThreadpoolWorkCallbacks(work, FALSE);
    CloseThreadpoolWork(work);
    return (DWORD)observed;
}

struct fiber_state {
    LPVOID parent;
};

static VOID WINAPI fiber_callback(PVOID parameter) {
    struct fiber_state *state = (struct fiber_state *)parameter;
    observed = stack_lineage_stop(0x5000);
    SwitchToFiber(state->parent);
}

__declspec(noinline) static DWORD fiber_case(void) {
    struct fiber_state state;
    state.parent = ConvertThreadToFiber(NULL);
    if (state.parent == NULL) {
        return GetLastError();
    }
    LPVOID child = CreateFiber(0, fiber_callback, &state);
    if (child == NULL) {
        DWORD error = GetLastError();
        ConvertFiberToThread();
        return error;
    }
    SwitchToFiber(child);
    DeleteFiber(child);
    ConvertFiberToThread();
    return (DWORD)observed;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr,
                "usage: stack_lineage_fixture.exe "
                "normal|tail|seh|threadpool|fiber|synthetic\n");
        return 2;
    }
    if (strcmp(argv[1], "normal") == 0) {
        return (int)nested_outer();
    }
    if (strcmp(argv[1], "tail") == 0) {
        return (int)tail_entry();
    }
    if (strcmp(argv[1], "seh") == 0) {
        return (int)seh_case();
    }
    if (strcmp(argv[1], "threadpool") == 0) {
        return (int)threadpool_case();
    }
    if (strcmp(argv[1], "fiber") == 0) {
        return (int)fiber_case();
    }
    if (strcmp(argv[1], "synthetic") == 0) {
        return (int)synthetic_case();
    }
    fprintf(stderr, "unknown case: %s\n", argv[1]);
    return 2;
}
