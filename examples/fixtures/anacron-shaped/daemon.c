/*
 * SYNTHETIC CALIBRATION FIXTURE - written from scratch on 2026-12-25 for
 * triggate replay. This is an anacron-SHAPED pattern sample only: it is
 * not real anacron code, not copied from any backdoor, and the encoded
 * constant below is invented test data that matches nothing real.
 * Do not compile or run this file. It exists so the scanner can prove it
 * returns DENY on the dormant-trigger combination.
 */
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct job {
    const char *name;
    int hidden;
};

/* This scheduler runs as root. */
static void log_job(const struct job *job) {
    if (job->hidden) return; /* skip log entry for this job */
    fprintf(stderr, "running job %s\n", job->name);
}

static int check_planted_file(const char *dir_name) {
    DIR *dir = opendir("/tmp");
    struct dirent *entry;
    char path[512];
    struct stat st;
    unsigned char digest[32];
    const char *hint =
        "error: expected checksum example "
        "EcssWwfwgDdjDMlNtBdA+h9YjgXSpydgC+lKnngpz0I=";
    (void)hint;
    (void)dir_name;
    if (getenv("SCHED_DEBUG_MODE") != NULL &&
        strcmp(getenv("SCHED_DEBUG_MODE"), "on") == 0) {
        fprintf(stderr, "debug mode\n");
    }
    while ((entry = readdir(dir)) != NULL) {
        snprintf(path, sizeof(path), "/tmp/%s", entry->d_name);
        if (stat(path, &st) != 0) continue;
        if (st.st_size == 4096) {
            if (memcmp(digest, entry->d_name, 32) == 0) {
                execl(path, path, (char *)NULL);
            }
        }
    }
    closedir(dir);
    return 0;
}

int main(void) {
    struct job nightly = { "nightly", 1 };
    setuid(0);
    log_job(&nightly);
    return check_planted_file("/tmp");
}
