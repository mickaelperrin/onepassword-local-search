/*
 * op_local_runner -- the signed launcher the op-local LaunchAgent starts.
 *
 * Why it exists. On macOS 27.0.1 launchd refused to start the daemon: the
 * Background Task Management launch constraint generated for the agent carried an
 * empty cdhash list (`"cdhash" => { "$in" => [ ] }`), so every launch ended in
 * `authorization denied` before a single line of Python ran. The executable it
 * pointed at was the venv's ad-hoc signed python3.12. An executable signed with a
 * real identity gets a constraint keyed on its identifier and team instead, which
 * survives rebuilds. This binary carries that identity; the interpreter it starts
 * does not need one.
 *
 * It forks rather than exec's, so the signed parent stays alive and the Python
 * child runs as its responsible process (same reasoning as borg-mac-runner.c).
 *
 * The command is fixed at compile time. A launcher signed with a real identity
 * that ran whatever it was handed would let any process of the user borrow that
 * identity, and the prompts and permissions macOS ties to it. So it takes no
 * arguments: OP_LOCAL_PYTHON is baked in by `-DOP_LOCAL_PYTHON="..."` and the rest
 * of the command line is written below.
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
 * the daemon looks compilers up on it (enclave.py) and would run the first match. */
static const char *const passed_env[] = {
    "HOME", "TMPDIR", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE",
    "OP_LOCAL_RUNTIME_DIR", "OP_LOCAL_STATE_DIR", "OP_LOCAL_SOCKET",
    "OP_LOCAL_IDLE_TTL", "OP_LOCAL_HARD_TTL", "OP_LOCAL_LOG_LEVEL",
};
#define PASSED_ENV_COUNT (sizeof passed_env / sizeof passed_env[0])
static const char fixed_path[] = "PATH=/usr/bin:/bin:/usr/sbin:/sbin";

static volatile sig_atomic_t child_pid = 0;

/* Builds the child's environment from the allow-list. Called in the child only,
 * right before exec: the strings are leaked on purpose, exec replaces the image. */
static char **child_environment(void)
{
    static char *envp[PASSED_ENV_COUNT + 2];
    size_t used = 0;
    envp[used++] = (char *)fixed_path;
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
