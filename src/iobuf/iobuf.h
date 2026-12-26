#ifndef AV_IOBUF_H
#define AV_IOBUF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IOBUF_DEFAULT_CAPACITY 65536u

typedef struct {
    int       fd;
    uint8_t  *data;
    size_t    capacity;
    size_t    len;          /* valid bytes currently in buffer */
    size_t    overlap;      /* trailing bytes preserved across refills */
    uint64_t  file_offset;  /* file offset corresponding to data[0] */
    uint64_t  total_read;   /* total raw bytes read from fd */
    uint64_t  refills;      /* number of OS read() syscalls performed */
    bool      eof;
    bool      error;
    bool      owns_buffer;
} IoBuffer;

typedef struct {
    const uint8_t *ptr;
    size_t         len;          /* total bytes in window (overlap + fresh) */
    size_t         fresh_offset; /* index where newly read bytes start */
    size_t         fresh_len;    /* count of newly read bytes */
    uint64_t       window_offset;/* file offset of ptr[0] */
} IoChunk;

int  iobuf_open(IoBuffer *buf, const char *path, size_t capacity, size_t overlap);
int  iobuf_next_chunk(IoBuffer *buf, IoChunk *out_chunk);
void iobuf_close(IoBuffer *buf);

#endif /* AV_IOBUF_H */
