#include "iobuf.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <io.h>
#define av_open_ro(p)      _open((p), _O_RDONLY | _O_BINARY)
#define av_read(fd, b, n)  _read((fd), (b), (unsigned int)(n))
#define av_close(fd)       _close((fd))
#else
#include <unistd.h>
#define av_open_ro(p)      open((p), O_RDONLY)
#define av_read(fd, b, n)  read((fd), (b), (n))
#define av_close(fd)       close((fd))
#endif

int iobuf_open(IoBuffer *buf, const char *path, size_t capacity, size_t overlap) {
    if (!buf || !path) {
        return -1;
    }
    memset(buf, 0, sizeof(*buf));
    buf->fd = -1;

    if (capacity == 0) {
        capacity = IOBUF_DEFAULT_CAPACITY;
    }
    if (overlap >= capacity) {
        return -1;
    }

    int fd = av_open_ro(path);
    if (fd < 0) {
        return -1;
    }

    uint8_t *mem = (uint8_t *)malloc(capacity);
    if (!mem) {
        av_close(fd);
        return -1;
    }

    buf->fd = fd;
    buf->data = mem;
    buf->capacity = capacity;
    buf->overlap = overlap;
    buf->owns_buffer = true;
    return 0;
}

int iobuf_next_chunk(IoBuffer *buf, IoChunk *out_chunk) {
    if (!buf || !out_chunk || buf->fd < 0 || buf->error) {
        return -1;
    }
    if (buf->eof) {
        return 0;
    }

    size_t keep = 0;
    if (buf->len > 0 && buf->overlap > 0) {
        keep = (buf->len < buf->overlap) ? buf->len : buf->overlap;
        memmove(buf->data, buf->data + (buf->len - keep), keep);
        buf->file_offset += (uint64_t)(buf->len - keep);
    } else if (buf->len > 0) {
        buf->file_offset += (uint64_t)buf->len;
    }

    size_t space = buf->capacity - keep;
    size_t newly_read = 0;

    while (newly_read < space) {
        int n = (int)av_read(buf->fd, buf->data + keep + newly_read, space - newly_read);
        if (n < 0) {
            buf->error = true;
            return -1;
        }
        buf->refills++;
        if (n == 0) {
            buf->eof = true;
            break;
        }
        newly_read += (size_t)n;
        buf->total_read += (uint64_t)n;
    }

    if (newly_read == 0) {
        buf->len = keep;
        return 0;
    }

    buf->len = keep + newly_read;
    out_chunk->ptr = buf->data;
    out_chunk->len = buf->len;
    out_chunk->fresh_offset = keep;
    out_chunk->fresh_len = newly_read;
    out_chunk->window_offset = buf->file_offset;
    return 1;
}

void iobuf_close(IoBuffer *buf) {
    if (!buf) {
        return;
    }
    if (buf->fd >= 0) {
        av_close(buf->fd);
        buf->fd = -1;
    }
    if (buf->owns_buffer && buf->data) {
        free(buf->data);
    }
    buf->data = NULL;
    buf->capacity = 0;
    buf->len = 0;
}
