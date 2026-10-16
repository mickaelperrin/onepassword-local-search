/*
 * op_local_runner -- the signed launcher the op-local LaunchAgent starts.
 *
 * Why it exists. Since macOS 27.0.1, a daemon started by launchd may not read the
 * 1Password database: it lives in another application's Group Container, which
 * TCC protects. Started directly as the venv's python3.12, the daemon was refused
 * (`open(...1password.sqlite) - Operation not permitted`, logged by SQLite as
 * `authorization denied`) and had no stable identity to grant access to: an
 * ad-hoc signed interpreter changes fingerprint with every rebuild. This binary,
 * signed with a real identity, is what Full Disk Access is granted to, and the
 * grant survives rebuilds.
 *
 * It forks rather than exec's, so the signed parent stays alive and remains the
 * responsible process TCC checks for the Python child (same reasoning as
 * borg-mac-runner.c). Everything the child runs therefore uses that grant.
 *
 * The command is fixed at compile time. A launcher holding Full Disk Access that
 * ran whatever it was handed would lend that access to any process of the user.
 * So it takes no arguments: OP_LOCAL_PYTHON is baked in by `-DOP_LOCAL_PYTHON="..."`
 * and the rest of the command line is written below; the environment it passes on
 * is filtered too (see passed_env). What it does not prevent: the interpreter and
 * the code it imports stay writable by the user (an editable venv), so editing them
 * still runs with the grant.
 *
 * Signals. launchd stops the agent with SIGTERM. The daemon only handles SIGTERM
 * and SIGINT cleanly (it wipes its keys), so SIGHUP is relayed as SIGTERM.
 * Signals are blocked across fork() so one arriving before the child pid is known
 * cannot become kill(0, sig), which would hit the whole process group.
 *
 * Exit status: the child's, 128+n if it was killed by signal n, 127 if the exec
 * failed, 64 (EX_USAGE) if any argument was given.
 */

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef OP_LOCAL_PYTHON
#error "OP_LOCAL_PYTHON must be defined at compile time (-DOP_LOCAL_PYTHON=\"\\\"/path/to/python\\\"\")"
#endif

/* The child inherits whatever macOS grants this signed launcher, Full Disk Access
 * included, so nothing in its environment may steer what code it runs:
 * `launchctl setenv`, `open --env` and the agent plist all let any process of the
 * user set variables here. Only these names are passed on; PYTHON* and DYLD_* never
 * are, and Python also runs with -I (isolated mode). PATH is fixed, not inherited:
 * the daemon looks compilers up on it (enclave.py) and would run the first match.
 *
 * What chooses where the daemon keeps its files, and which program it hands the
 * unlock keys to, is not passed on from the environment at all: it is baked in at
 * compile time (`baked_env`) like the interpreter. Otherwise `open -n --env
 * OP_LOCAL_RUNTIME_DIR=... OpLocalDaemon.app` would start a second daemon, with this
 * app's access, on directories the caller picked. */
static const char *const passed_env[] = {
    "HOME", "TMPDIR", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE",
    "OP_LOCAL_IDLE_TTL", "OP_LOCAL_HARD_TTL", "OP_LOCAL_LOG_LEVEL",
};
#define PASSED_ENV_COUNT (sizeof passed_env / sizeof passed_env[0])
static const char fixed_path[] = "PATH=/usr/bin:/bin:/usr/sbin:/sbin";

/* `NAME=value` strings from -DOP_LOCAL_*="..." . A name left undefined is simply not
 * set, and the daemon uses its default. An empty OP_LOCAL_ENCLAVE_HELPER means "no
 * helper": the daemon must not build one of its own. */
static char *const baked_env[] = {
#ifdef OP_LOCAL_RUNTIME_DIR
    "OP_LOCAL_RUNTIME_DIR=" OP_LOCAL_RUNTIME_DIR,
#endif
#ifdef OP_LOCAL_STATE_DIR
    "OP_LOCAL_STATE_DIR=" OP_LOCAL_STATE_DIR,
#endif
#ifdef OP_LOCAL_ENCLAVE_HELPER
    "OP_LOCAL_ENCLAVE_HELPER=" OP_LOCAL_ENCLAVE_HELPER,
#endif
#ifdef OP_LOCAL_ENCLAVE_CDHASH
    "OP_LOCAL_ENCLAVE_CDHASH=" OP_LOCAL_ENCLAVE_CDHASH,
#endif
    NULL,
};
#define BAKED_ENV_COUNT (sizeof baked_env / sizeof baked_env[0])

static volatile sig_atomic_t child_pid = 0;

/* Builds the child's environment from the allow-list. Called in the child only,
 * right before exec: the strings are leaked on purpose, exec replaces the image. */
static char **child_environment(void)
{
    static char *envp[PASSED_ENV_COUNT + BAKED_ENV_COUNT + 2];
    size_t used = 0;
    envp[used++] = (char *)fixed_path;
    for (size_t i = 0; baked_env[i] != NULL; i++)
        envp[used++] = baked_env[i];
    for (size_t i = 0; i < PASSED_ENV_COUNT; i++) {
        const char *value = getenv(passed_env[i]);
        if (value == NULL)
            continue;
        size_t size = strlen(passed_env[i]) + strlen(value) + 2;
        char *entry = malloc(size);
        if (entry == NULL)
            continue;
        snprintf(entry, size, "%s=%s", passed_env[i], value);
        envp[used++] = entry;
    }
    envp[used] = NULL;
    return envp;
}

static void relay(int sig)
{
    pid_t pid = (pid_t)child_pid;
    if (pid > 0)
        kill(pid, sig == SIGHUP ? SIGTERM : sig);
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        fprintf(stderr, "%s: takes no arguments\n", argv[0]);
        return 64;
    }

    char *const command[] = {
        (char *)OP_LOCAL_PYTHON, "-I", "-m", "onepassword_local_search", "daemon", "run", NULL,
    };

    sigset_t relayed, previous;
    sigemptyset(&relayed);
    sigaddset(&relayed, SIGTERM);
    sigaddset(&relayed, SIGINT);
    sigaddset(&relayed, SIGHUP);
    sigprocmask(SIG_BLOCK, &relayed, &previous);

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        /* The child must not inherit the blocked mask: a daemon that starts with
         * SIGTERM blocked can never be stopped. Handlers are not installed yet, so
         * the dispositions are already the defaults. */
        sigprocmask(SIG_SETMASK, &previous, NULL);
        execve(command[0], command, child_environment());
        fprintf(stderr, "%s: cannot execute %s: %s\n", argv[0], command[0], strerror(errno));
        _exit(127);
    }

    child_pid = pid;
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = relay;
    sigemptyset(&action.sa_mask);
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGINT, &action, NULL);
    sigaction(SIGHUP, &action, NULL);
    /* Anything that arrived meanwhile is delivered now, with child_pid set. */
    sigprocmask(SIG_SETMASK, &previous, NULL);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            perror("waitpid");
            return 1;
        }
    }
    /* The pid is reaped and may be reused: stop relaying to it. */
    child_pid = 0;
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    if (WIFSIGNALED(status))
        return 128 + WTERMSIG(status);
    return 1;
}
