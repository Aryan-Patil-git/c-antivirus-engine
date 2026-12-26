#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "walker.h"

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static int walk_recursive_win(const char *path, int depth, FileVisitCallback cb, void *ctx) {
    if (depth > WALKER_MAX_DEPTH) {
        return 0;
    }
    DWORD attrs = GetFileAttributesA(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        return -1;
    }
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) {
        return 0; /* Skip symlinks/junctions to prevent cycles */
    }
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        WIN32_FILE_ATTRIBUTE_DATA info;
        uint64_t size = 0;
        if (GetFileAttributesExA(path, GetFileExInfoStandard, &info)) {
            size = ((uint64_t)info.nFileSizeHigh << 32) | (uint64_t)info.nFileSizeLow;
        }
        return cb(path, size, ctx);
    }

    char pattern[MAX_PATH];
    int n = snprintf(pattern, sizeof(pattern), "%s\\*", path);
    if (n < 0 || (size_t)n >= sizeof(pattern)) {
        return -1;
    }

    WIN32_FIND_DATAA fd;
    HANDLE hFind = FindFirstFileA(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        return 0;
    }

    int rc = 0;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) {
            continue;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            continue;
        }
        char child[MAX_PATH];
        int cn = snprintf(child, sizeof(child), "%s\\%s", path, fd.cFileName);
        if (cn < 0 || (size_t)cn >= sizeof(child)) {
            continue;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            rc = walk_recursive_win(child, depth + 1, cb, ctx);
        } else {
            uint64_t size = ((uint64_t)fd.nFileSizeHigh << 32) | (uint64_t)fd.nFileSizeLow;
            rc = cb(child, size, ctx);
        }
        if (rc != 0) {
            break;
        }
    } while (FindNextFileA(hFind, &fd));

    FindClose(hFind);
    return rc;
}

int fs_walk_path(const char *root_path, FileVisitCallback callback, void *user_ctx) {
    if (!root_path || !callback) {
        return -1;
    }
    return walk_recursive_win(root_path, 0, callback, user_ctx);
}

#else
#include <dirent.h>
#include <sys/stat.h>

static int walk_recursive_posix(const char *path, int depth, FileVisitCallback cb, void *ctx) {
    if (depth > WALKER_MAX_DEPTH) {
        return 0;
    }
    struct stat st;
    if (lstat(path, &st) != 0) {
        return -1;
    }
    if (S_ISLNK(st.st_mode)) {
        return 0;
    }
    if (S_ISREG(st.st_mode)) {
        return cb(path, (uint64_t)st.st_size, ctx);
    }
    if (!S_ISDIR(st.st_mode)) {
        return 0;
    }

    DIR *dir = opendir(path);
    if (!dir) {
        return 0;
    }
    struct dirent *ent;
    int rc = 0;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char child[4096];
        int cn = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
        if (cn < 0 || (size_t)cn >= sizeof(child)) {
            continue;
        }
        rc = walk_recursive_posix(child, depth + 1, cb, ctx);
        if (rc != 0) {
            break;
        }
    }
    closedir(dir);
    return rc;
}

int fs_walk_path(const char *root_path, FileVisitCallback callback, void *user_ctx) {
    if (!root_path || !callback) {
        return -1;
    }
    return walk_recursive_posix(root_path, 0, callback, user_ctx);
}
#endif
