#ifndef AV_WALKER_H
#define AV_WALKER_H

#include <stddef.h>
#include <stdint.h>

#define WALKER_MAX_DEPTH 64

/* Higher-order callback invoked for each regular file discovered.
 * Return 0 to continue traversal, non-zero to stop early. */
typedef int (*FileVisitCallback)(const char *file_path, uint64_t file_size, void *user_ctx);

int fs_walk_path(const char *root_path, FileVisitCallback callback, void *user_ctx);

#endif /* AV_WALKER_H */
