/*
 * SYNTHETIC CALIBRATION FIXTURE - written from scratch on 2026-12-25 for
 * triggate replay. A clean privileged scheduler shape: context only, a
 * fixed helper path, and every job logged. Expected verdict: PASS.
 */
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

struct job {
    const char *name;
    const char *helper;
};

/* This scheduler runs as root. */
static void log_job(const struct job *job) {
    fprintf(stderr, "running job %s via %s\n", job->name, job->helper);
}

static int run_job(const struct job *job) {
    struct stat st;
    pid_t pid;
    int status = 0;
    if (stat(job->helper, &st) != 0 || st.st_size <= 0) {
        fprintf(stderr, "helper missing or empty: %s\n", job->helper);
        return 1;
    }
    log_job(job);
    pid = fork();
    if (pid == 0) {
        execl(job->helper, job->helper, (char *)NULL);
        _exit(127);
    }
    waitpid(pid, &status, 0);
    fprintf(stderr, "job %s finished with status %d\n", job->name, status);
    return status;
}

int main(void) {
    struct job nightly = { "nightly", "/usr/libexec/scheduler-nightly" };
    setuid(0);
    return run_job(&nightly);
}
