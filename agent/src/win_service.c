/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifdef _WIN32

#include "win_service.h"
#include "opslet/fmt.h"

#include <windows.h>
#include <winsvc.h>

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WIN_SVC_WAIT_HINT_MS 10000u
#define WIN_SVC_EVENT_BUF_CAP 1024u

static CRITICAL_SECTION      g_svc_cs;
static HANDLE                g_svc_done_event = NULL;
static SERVICE_STATUS_HANDLE g_svc_status_handle = NULL;
static SERVICE_STATUS        g_svc_status;
static bool                  g_svc_stopped = false;
static bool                  g_svc_stop_requested = false;
static wchar_t               g_svc_name[260] = L"opslet";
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
            EnterCriticalSection(&g_svc_cs);
            g_svc_stop_requested = true;
            svc_report_status_locked(SERVICE_STOP_PENDING, NO_ERROR, 0, WIN_SVC_WAIT_HINT_MS);
            LeaveCriticalSection(&g_svc_cs);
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
    {
        size_t nlen = wcslen(svc_name);
        if (nlen >= (sizeof(g_svc_name) / sizeof(g_svc_name[0]))) {
            nlen = (sizeof(g_svc_name) / sizeof(g_svc_name[0])) - 1u;
        }
        memcpy(g_svc_name, svc_name, nlen * sizeof(wchar_t));
        g_svc_name[nlen] = L'\0';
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
    g_svc_stop_requested = false;
    memset(&g_svc_status, 0, sizeof(g_svc_status));
    svc_report_status_locked(SERVICE_START_PENDING, NO_ERROR, 0, WIN_SVC_WAIT_HINT_MS);
    LeaveCriticalSection(&g_svc_cs);

    /* Use the process-level command line (saved_argv from GetCommandLineW)
     * rather than ServiceMain's lpszArgv so binPath arguments such as -c are loaded. */
    rc = g_svc_run_fn(g_svc_argc, g_svc_argv, svc_on_ready, svc_on_error, NULL);

    /* Arbitrate terminal status under g_svc_cs: an external STOP/SHUTDOWN always
     * overrides a non-zero restart exit code so SCM never restarts a stopped service. */
    EnterCriticalSection(&g_svc_cs);
    if (g_svc_stop_requested || rc == 0) {
        g_svc_exit_code = 0;
        svc_report_status_locked(SERVICE_STOPPED, NO_ERROR, 0, 0);
    } else {
        g_svc_exit_code = rc;
        svc_report_status_locked(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR, (DWORD) rc, 0);
    }
    LeaveCriticalSection(&g_svc_cs);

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
            opslet_fprintf(stderr,
                    "error: --win-service must be started by the Windows Service Control Manager "
                    "(omit --win-service to run in the foreground)\n");
        } else {
            opslet_fprintf(stderr, "error: StartServiceCtrlDispatcherW failed (error %lu)\n",
                    (unsigned long) err);
        }
        return 1;
    }

    return exit_code;
}

int win_service_check_restart_ready(char *err_buf, size_t err_cap) {
    SC_HANDLE scm = NULL;
    SC_HANDLE svc = NULL;
    DWORD needed = 0u;
    LPQUERY_SERVICE_CONFIGW cfg = NULL;
    SERVICE_FAILURE_ACTIONS_FLAG flag;
    LPSERVICE_FAILURE_ACTIONSW fa = NULL;
    DWORD i;
    int rc = -1;

    if (err_buf != NULL && err_cap > 0u) {
        err_buf[0] = '\0';
    }

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (scm == NULL) {
        DWORD err = GetLastError();
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap,
                     "cannot open SCM to verify restart policy (error %lu)",
                     (unsigned long) err);
        }
        return -1;
    }

    svc = OpenServiceW(scm, g_svc_name, SERVICE_QUERY_CONFIG);
    if (svc == NULL) {
        DWORD err = GetLastError();
        if (err_buf != NULL && err_cap > 0u) {
            if (err == ERROR_ACCESS_DENIED) {
                opslet_snprintf(err_buf, err_cap,
                         "cannot verify Windows Service restart policy: SERVICE_QUERY_CONFIG access denied");
            } else {
                opslet_snprintf(err_buf, err_cap,
                         "cannot open Windows Service for config query (error %lu)",
                         (unsigned long) err);
            }
        }
        goto cleanup;
    }

    /* 1. Verify service is not disabled. */
    if (!QueryServiceConfigW(svc, NULL, 0u, &needed) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        DWORD err = GetLastError();
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap,
                     "QueryServiceConfigW failed (error %lu)", (unsigned long) err);
        }
        goto cleanup;
    }
    if (needed == 0u || needed > 65536u) {
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap, "unexpected Windows Service config size");
        }
        goto cleanup;
    }
    cfg = (LPQUERY_SERVICE_CONFIGW) calloc(1u, needed);
    if (cfg == NULL) {
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap, "out of memory querying service config");
        }
        goto cleanup;
    }
    if (!QueryServiceConfigW(svc, cfg, needed, &needed)) {
        DWORD err = GetLastError();
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap,
                     "QueryServiceConfigW failed (error %lu)", (unsigned long) err);
        }
        goto cleanup;
    }
    if (cfg->dwStartType == SERVICE_DISABLED) {
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap,
                     "Windows Service is disabled; enable start type before remote restart");
        }
        goto cleanup;
    }

    /* 2. Verify non-crash failure actions flag (failureflag = 1). */
    memset(&flag, 0, sizeof(flag));
    needed = 0u;
    if (!QueryServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                              (LPBYTE) &flag, (DWORD) sizeof(flag), &needed)) {
        DWORD err = GetLastError();
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap,
                     "QueryServiceConfig2W(failureflag) failed (error %lu)",
                     (unsigned long) err);
        }
        goto cleanup;
    }
    if (!flag.fFailureActionsOnNonCrashFailures) {
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap,
                     "Windows Service failureflag is disabled; run 'sc.exe failureflag <name> 1'");
        }
        goto cleanup;
    }

    /* 3. Verify failure actions list is non-empty and every entry is SC_ACTION_RESTART. */
    needed = 0u;
    if (!QueryServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, NULL, 0u, &needed) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        DWORD err = GetLastError();
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap,
                     "QueryServiceConfig2W(failure actions) failed (error %lu)",
                     (unsigned long) err);
        }
        goto cleanup;
    }
    if (needed < (DWORD) sizeof(SERVICE_FAILURE_ACTIONSW) || needed > 65536u) {
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap,
                     "Windows Service has no valid failure recovery actions configured");
        }
        goto cleanup;
    }
    fa = (LPSERVICE_FAILURE_ACTIONSW) calloc(1u, needed);
    if (fa == NULL) {
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap, "out of memory querying failure actions");
        }
        goto cleanup;
    }
    if (!QueryServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS,
                              (LPBYTE) fa, needed, &needed)) {
        DWORD err = GetLastError();
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap,
                     "QueryServiceConfig2W(failure actions) failed (error %lu)",
                     (unsigned long) err);
        }
        goto cleanup;
    }
    if (fa->cActions == 0u || fa->lpsaActions == NULL) {
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap,
                     "Windows Service has no failure restart actions; configure 'sc.exe failure'");
        }
        goto cleanup;
    }
    for (i = 0u; i < fa->cActions; i++) {
        if (fa->lpsaActions[i].Type != SC_ACTION_RESTART) {
            if (err_buf != NULL && err_cap > 0u) {
                opslet_snprintf(err_buf, err_cap,
                         "all Windows Service failure actions must be restart (action[%lu] is not restart)",
                         (unsigned long) i);
            }
            goto cleanup;
        }
    }

    rc = 0;

cleanup:
    free(fa);
    free(cfg);
    if (svc != NULL) {
        CloseServiceHandle(svc);
    }
    if (scm != NULL) {
        CloseServiceHandle(scm);
    }
    return rc;
}

#endif /* _WIN32 */
