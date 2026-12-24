/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifdef _WIN32

#include "win_service.h"

#include <windows.h>
#include <winsvc.h>

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#define WIN_SVC_WAIT_HINT_MS 10000u
#define WIN_SVC_EVENT_BUF_CAP 1024u

static CRITICAL_SECTION      g_svc_cs;
static HANDLE                g_svc_done_event = NULL;
static SERVICE_STATUS_HANDLE g_svc_status_handle = NULL;
static SERVICE_STATUS        g_svc_status;
static bool                  g_svc_stopped = false;
static int                   g_svc_argc = 0;
static char                **g_svc_argv = NULL;
static win_service_run_fn    g_svc_run_fn = NULL;
static win_service_stop_fn   g_svc_stop_fn = NULL;
static int                   g_svc_exit_code = 0;

static void win_service_log_error(const char *msg) {
    static const wchar_t k_fallback[] = L"opslet service error";
    HANDLE ev;
    wchar_t wbuf[WIN_SVC_EVENT_BUF_CAP];
    const char *src = (msg != NULL && msg[0] != '\0') ? msg : "opslet service error";
    int wlen;
    LPCWSTR strings[1];

    ev = RegisterEventSourceW(NULL, L"opslet");
    if (ev == NULL) {
        return;
    }

    /* Best-effort UTF-8 to UTF-16 conversion without MB_ERR_INVALID_CHARS so an
     * unexpected byte never causes the error record to be dropped. */
    wlen = MultiByteToWideChar(CP_UTF8, 0, src, -1, wbuf, (int) WIN_SVC_EVENT_BUF_CAP);
    if (wlen <= 0) {
        size_t slen = strlen(src);
        if (slen > WIN_SVC_EVENT_BUF_CAP - 1u) {
            slen = WIN_SVC_EVENT_BUF_CAP - 1u;
        }
        wlen = MultiByteToWideChar(CP_UTF8, 0, src, (int) slen,
                                   wbuf, (int) (WIN_SVC_EVENT_BUF_CAP - 1u));
        if (wlen > 0) {
            wbuf[wlen] = L'\0';
        } else {
            memcpy(wbuf, k_fallback, sizeof(k_fallback));
        }
    }

    strings[0] = wbuf;
    (void) ReportEventW(ev, EVENTLOG_ERROR_TYPE, 0, 1, NULL, 1, 0, strings, NULL);
    (void) DeregisterEventSource(ev);
}

static void svc_report_status_locked(DWORD state, DWORD win32_exit,
                                     DWORD svc_exit, DWORD wait_hint) {
    if (g_svc_status_handle == NULL || g_svc_stopped) {
        return;
    }
    if (g_svc_status.dwCurrentState == SERVICE_STOP_PENDING && state == SERVICE_RUNNING) {
        return;
    }

    g_svc_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svc_status.dwCurrentState = state;
    g_svc_status.dwWin32ExitCode = win32_exit;
    g_svc_status.dwServiceSpecificExitCode = svc_exit;

    if (state == SERVICE_RUNNING) {
        g_svc_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
        g_svc_status.dwCheckPoint = 0;
        g_svc_status.dwWaitHint = 0;
    } else if (state == SERVICE_STOPPED) {
        g_svc_status.dwControlsAccepted = 0;
        g_svc_status.dwCheckPoint = 0;
        g_svc_status.dwWaitHint = 0;
        g_svc_stopped = true;
    } else {
        g_svc_status.dwControlsAccepted = 0;
        g_svc_status.dwCheckPoint++;
        g_svc_status.dwWaitHint = wait_hint;
    }

    (void) SetServiceStatus(g_svc_status_handle, &g_svc_status);
}

static void svc_report_status(DWORD state, DWORD win32_exit, DWORD svc_exit, DWORD wait_hint) {
    EnterCriticalSection(&g_svc_cs);
    svc_report_status_locked(state, win32_exit, svc_exit, wait_hint);
    LeaveCriticalSection(&g_svc_cs);
}

static DWORD WINAPI svc_ctrl_handler(DWORD control, DWORD event_type,
                                     LPVOID event_data, LPVOID context) {
    (void) event_type;
    (void) event_data;
    (void) context;

    switch (control) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
            svc_report_status(SERVICE_STOP_PENDING, NO_ERROR, 0, WIN_SVC_WAIT_HINT_MS);
            if (g_svc_stop_fn != NULL) {
                g_svc_stop_fn();
            }
            return NO_ERROR;

        case SERVICE_CONTROL_INTERROGATE:
            EnterCriticalSection(&g_svc_cs);
            if (g_svc_status_handle != NULL && g_svc_status.dwCurrentState != 0) {
                (void) SetServiceStatus(g_svc_status_handle, &g_svc_status);
            }
            LeaveCriticalSection(&g_svc_cs);
            return NO_ERROR;

        default:
            return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

static void svc_on_ready(void *ctx) {
    (void) ctx;
    svc_report_status(SERVICE_RUNNING, NO_ERROR, 0, 0);
}

static void svc_on_error(const char *msg, void *ctx) {
    (void) ctx;
    win_service_log_error(msg);
}

static VOID WINAPI svc_main(DWORD dwArgc, LPWSTR *lpszArgv) {
    LPCWSTR svc_name = L"opslet";
    SERVICE_STATUS_HANDLE handle;
    int rc;

    if (dwArgc > 0 && lpszArgv != NULL && lpszArgv[0] != NULL && lpszArgv[0][0] != L'\0') {
        svc_name = lpszArgv[0];
    }

    handle = RegisterServiceCtrlHandlerExW(svc_name, svc_ctrl_handler, NULL);
    if (handle == NULL) {
        win_service_log_error("RegisterServiceCtrlHandlerExW failed");
        g_svc_exit_code = 1;
        if (g_svc_done_event != NULL) {
            (void) SetEvent(g_svc_done_event);
        }
        return;
    }

    EnterCriticalSection(&g_svc_cs);
    g_svc_status_handle = handle;
    g_svc_stopped = false;
    memset(&g_svc_status, 0, sizeof(g_svc_status));
    svc_report_status_locked(SERVICE_START_PENDING, NO_ERROR, 0, WIN_SVC_WAIT_HINT_MS);
    LeaveCriticalSection(&g_svc_cs);

    /* Use the process-level command line (saved_argv from GetCommandLineW)
     * rather than ServiceMain's lpszArgv so binPath arguments such as -c are loaded. */
    rc = g_svc_run_fn(g_svc_argc, g_svc_argv, svc_on_ready, svc_on_error, NULL);
    g_svc_exit_code = rc;

    if (rc == 0) {
        svc_report_status(SERVICE_STOPPED, NO_ERROR, 0, 0);
    } else {
        svc_report_status(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR, (DWORD) rc, 0);
    }

    /* Signal only after SERVICE_STOPPED has returned and g_svc_cs is released so
     * win_service_run() never destroys g_svc_cs while svc_main still holds it. */
    if (g_svc_done_event != NULL) {
        (void) SetEvent(g_svc_done_event);
    }
}

int win_service_run(int argc, char **argv,
                    win_service_run_fn run_fn,
                    win_service_stop_fn stop_fn) {
    wchar_t default_name[] = L"opslet";
    SERVICE_TABLE_ENTRYW dispatch_table[2];
    BOOL ok;
    DWORD err;
    int exit_code;

    if (run_fn == NULL) {
        return 1;
    }

    g_svc_argc = argc;
    g_svc_argv = argv;
    g_svc_run_fn = run_fn;
    g_svc_stop_fn = stop_fn;
    g_svc_exit_code = 0;
    g_svc_status_handle = NULL;
    g_svc_stopped = false;
    memset(&g_svc_status, 0, sizeof(g_svc_status));

    InitializeCriticalSection(&g_svc_cs);
    g_svc_done_event = CreateEventW(NULL, TRUE, FALSE, NULL);

    dispatch_table[0].lpServiceName = default_name;
    dispatch_table[0].lpServiceProc = svc_main;
    dispatch_table[1].lpServiceName = NULL;
    dispatch_table[1].lpServiceProc = NULL;

    ok = StartServiceCtrlDispatcherW(dispatch_table);
    err = ok ? 0u : GetLastError();

    if (ok && g_svc_done_event != NULL) {
        (void) WaitForSingleObject(g_svc_done_event, 5000);
    }
    exit_code = g_svc_exit_code;

    if (g_svc_done_event != NULL) {
        (void) CloseHandle(g_svc_done_event);
        g_svc_done_event = NULL;
    }
    DeleteCriticalSection(&g_svc_cs);

    if (!ok) {
        if (err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            fprintf(stderr,
                    "error: --win-service must be started by the Windows Service Control Manager "
                    "(omit --win-service to run in the foreground)\n");
        } else {
            fprintf(stderr, "error: StartServiceCtrlDispatcherW failed (error %lu)\n",
                    (unsigned long) err);
        }
        return 1;
    }

    return exit_code;
}

#endif /* _WIN32 */
