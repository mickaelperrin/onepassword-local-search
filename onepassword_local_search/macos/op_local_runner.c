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
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef OP_LOCAL_PYTHON
#error "OP_LOCAL_PYTHON must be defined at compile time (-DOP_LOCAL_PYTHON=\"\\\"/path/to/python\\\"\")"
#endif

static volatile sig_atomic_t child_pid = 0;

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
        (char *)OP_LOCAL_PYTHON, "-m", "onepassword_local_search", "daemon", "run", NULL,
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
        execv(command[0], command);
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
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    if (WIFSIGNALED(status))
        return 128 + WTERMSIG(status);
    return 1;
}
