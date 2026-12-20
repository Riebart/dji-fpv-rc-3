#include "duss_tap.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

pid_t find_pid_by_name(const char *target_name) {
    DIR *d = opendir("/proc");
    if (!d) return -1;

    struct dirent *ent;
    pid_t found = -1;
    int matches = 0;

    while ((ent = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        pid_t pid = (pid_t)strtol(ent->d_name, NULL, 10);
        if (pid <= 0) continue;

        char path[256];
        snprintf(path, sizeof(path), "/proc/%d/comm", pid);
        FILE *f = fopen(path, "r");
        char comm[256] = {0};
        if (f) {
            if (fgets(comm, sizeof(comm), f)) {
                size_t len = strlen(comm);
                while (len > 0 && (comm[len - 1] == '\n' || comm[len - 1] == '\r')) {
                    comm[--len] = '\0';
                }
            }
            fclose(f);
        }

        bool match = (strcmp(comm, target_name) == 0);
        if (!match) {
            snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
            f = fopen(path, "rb");
            if (f) {
                char cmd[512] = {0};
                size_t n = fread(cmd, 1, sizeof(cmd) - 1, f);
                fclose(f);
                if (n > 0) {
                    const char *base = strrchr(cmd, '/');
                    base = base ? base + 1 : cmd;
                    if (strcmp(base, target_name) == 0 || strcmp(cmd, target_name) == 0) {
                        match = true;
                    }
                }
            }
        }

        if (match) {
            found = pid;
            matches++;
        }
    }
    closedir(d);

    if (matches == 0) return -1;
    if (matches > 1) {
        fprintf(stderr, "warn: %d processes matched '%s'; using PID %d\n",
                matches, target_name, found);
    }
    return found;
}

bool find_unix_inode_for_name(const char *abstract_name, char *out_ino, size_t out_sz) {
    FILE *f = fopen("/proc/net/unix", "r");
    if (!f) return false;

    char line[1024];
    bool ok = false;

    while (fgets(line, sizeof(line), f)) {
        const char *p = line;
        const char *cols[8] = {0};
        size_t col_lens[8] = {0};
        int col = 0;

        while (*p && col < 7) {
            while (*p == ' ' || *p == '\t') p++;
            if (*p == '\0' || *p == '\n' || *p == '\r') break;
            const char *start = p;
            while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
            cols[col] = start;
            col_lens[col] = (size_t)(p - start);
            col++;
        }
        if (col < 7) continue;

        while (*p == ' ' || *p == '\t') p++;
        char path_buf[512] = {0};
        size_t plen = 0;
        while (*p && *p != '\n' && *p != '\r' && plen + 1 < sizeof(path_buf)) {
            path_buf[plen++] = *p++;
        }
        path_buf[plen] = '\0';

        const char *expected = abstract_name;
        char prefixed[512];
        if (abstract_name[0] != '@') {
            snprintf(prefixed, sizeof(prefixed), "@%s", abstract_name);
            expected = prefixed;
        }

        if (strcmp(path_buf, expected) == 0) {
            size_t copy_len = col_lens[6] < out_sz - 1 ? col_lens[6] : out_sz - 1;
            memcpy(out_ino, cols[6], copy_len);
            out_ino[copy_len] = '\0';
            ok = true;
            break;
        }
    }

    fclose(f);
    return ok;
}

int find_fd_for_path(pid_t pid, const char *target_path) {
    char dirpath[128];
    snprintf(dirpath, sizeof(dirpath), "/proc/%d/fd", pid);
    DIR *d = opendir(dirpath);
    if (!d) return -1;

    struct dirent *ent;
    int result = -1;
    while ((ent = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        char linkpath[512], target[256];
        snprintf(linkpath, sizeof(linkpath), "%s/%s", dirpath, ent->d_name);
        ssize_t n = readlink(linkpath, target, sizeof(target) - 1);
        if (n <= 0) continue;
        target[n] = '\0';
        if (strcmp(target, target_path) == 0) {
            result = atoi(ent->d_name);
            break;
        }
    }
    closedir(d);
    return result;
}

int find_fd_for_inode(pid_t pid, const char *inode) {
    char needle[128];
    snprintf(needle, sizeof(needle), "socket:[%s]", inode);
    return find_fd_for_path(pid, needle);
}
