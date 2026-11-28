#ifndef EMBEDDED_GLIBC_H
#define EMBEDDED_GLIBC_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

// Core Standard C & Memory
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

// POSIX Process, Environment & Descriptors
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

// File System & I/O
#include <dirent.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>

// Threading & Synchronization
#include <pthread.h>
#include <sched.h>

// Networking & Event Polling
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/socket.h>

#endif // EMBEDDED_GLIBC_H
