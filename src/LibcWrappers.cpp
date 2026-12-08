// This file is part of the SymCC runtime.
//
// The SymCC runtime is free software: you can redistribute it and/or modify it
// under the terms of the GNU Lesser General Public License as published by the
// Free Software Foundation, either version 3 of the License, or (at your
// option) any later version.
//
// The SymCC runtime is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
// FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public License
// for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with SymCC. If not, see <https://www.gnu.org/licenses/>.

//
// Libc wrappers
//
// This file contains the wrappers around libc functions which add symbolic
// computations; using the wrappers frees instrumented code from having to link
// against an instrumented libc.
//
// We define a wrapper for function X with SYM(X), which just changes the name
// "X" to something predictable and hopefully unique. It is then up to the
// compiler pass to replace calls of X with calls of SYM(X).
//
// In general, the wrappers ask the solver to generate alternative parameter
// values, then call the wrapped function, create and store symbolic expressions
// matching the libc function's semantics, and finally return the wrapped
// function's result.

#include <atomic>
#include <cassert>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <mutex>
#include <string>
#include <variant>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "Config.h"
#include "LibcWrappers.h"
#include "SelectiveInput.h"
#include "Shadow.h"
#include <Runtime.h>

#define SYM(x) x##_symbolized

namespace {

/// The file descriptor referring to the symbolic input.
std::atomic<int> inputFileDescriptor{-1};

/// The current position in the (symbolic) input.
uint64_t inputOffset = 0;

/// Serializes OS/stdio input operations with symbolic inputOffset assignment.
/// Lock order when multiple locks are needed:
///   FILE * lock (flockfile) -> inputIoMutex() -> runtimeMutex().
std::recursive_mutex &inputIoMutex() {
  static auto *mutex = new std::recursive_mutex();
  return *mutex;
}

class FileStreamLock {
public:
  explicit FileStreamLock(FILE *stream) : stream_(stream) {
    if (stream_ != nullptr) {
      flockfile(stream_);
    }
  }
  ~FileStreamLock() {
    if (stream_ != nullptr) {
      funlockfile(stream_);
    }
  }
  FileStreamLock(const FileStreamLock &) = delete;
  FileStreamLock &operator=(const FileStreamLock &) = delete;

private:
  FILE *stream_;
};

bool isSymbolicInputFd(int fd) {
  return fd >= 0 && fd == inputFileDescriptor.load(std::memory_order_acquire);
}

bool isSymbolicInputStream(FILE *stream) {
  return stream != nullptr && isSymbolicInputFd(fileno(stream));
}

void concretizeShadowIfNeeded(void *buf, size_t len) {
  if (!g_has_symbolic_shadow.load(std::memory_order_acquire))
    return;

  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  if (!isConcrete(buf, len)) {
    ReadWriteShadow shadow(buf, len);
    std::fill(shadow.begin(), shadow.end(), nullptr);
  }
}

bool matchesConfiguredInputPath(const char *path) {
  auto *fileInput = std::get_if<FileInput>(&g_config.input);
  return fileInput != nullptr && path != nullptr &&
         strstr(path, fileInput->fileName.c_str()) != nullptr;
}

/// Tell the solver to try an alternative value than the given one.
template <typename V, typename F>
void tryAlternative(V value, SymExpr valueExpr, F caller) {
  if (valueExpr) {
    _sym_push_path_constraint(
        _sym_build_equal(valueExpr,
                         _sym_build_integer(value, sizeof(value) * 8)),
        true, reinterpret_cast<uintptr_t>(caller));
  }
}

// A partial specialization for pointer types for convenience.
template <typename E, typename F>
void tryAlternative(E *value, SymExpr valueExpr, F caller) {
  tryAlternative(reinterpret_cast<intptr_t>(value), valueExpr, caller);
}

void maybeSetInputFile(const char *path, int fd) {
  if (!matchesConfiguredInputPath(path))
    return;

  selectiveInput().preloadFileIfUnloaded(path);

  std::lock_guard<std::recursive_mutex> ioLock(inputIoMutex());
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  if (inputFileDescriptor.load(std::memory_order_acquire) != -1)
    std::cerr << "Warning: input file opened multiple times; this is not yet "
                 "supported"
              << std::endl;

  inputFileDescriptor.store(fd, std::memory_order_release);
  inputOffset = 0;
}

SymExpr symbolizeSingleInputByteLocked(uint8_t concreteByte) {
  const size_t offset = static_cast<size_t>(inputOffset++);
  SelectiveInput &selective = selectiveInput();
  selective.ingestByte(offset, concreteByte);
  _sym_record_input_byte(offset, concreteByte);
  _sym_publish_pending_candidates();

  SymExpr ret = nullptr;
  if (selective.isOffsetSymbolic(offset)) {
    g_has_symbolic_shadow.store(true, std::memory_order_release);
    selective.recordSymbolicOffset(offset);
    ret = _sym_build_zext(_sym_get_input_byte(offset, concreteByte),
                          sizeof(int) * 8 - 8);
  }
  selective.flushStatsIfEnabled(false);
  return ret;
}

bool checkRawStdinPipeAtEofNonBlocking(int fildes) {
  if (fildes != STDIN_FILENO ||
      (g_config.selectiveMode == SelectiveMode::All &&
       !g_config.hasSymbolicRanges) ||
      !std::holds_alternative<StdinInput>(g_config.input) ||
      selectiveInput().isPreloaded()) {
    return false;
  }
  const int savedErrno = errno;
  struct pollfd pfd {};
  pfd.fd = fildes;
  pfd.events = POLLIN;
  const bool atEof = (::poll(&pfd, 1, 0) > 0 &&
                      (pfd.revents & (POLLHUP | POLLERR)) != 0 &&
                      (pfd.revents & POLLIN) == 0);
  errno = savedErrno;
  return atEof;
}

} // namespace

void finishClosedStdinInput() {
  if (!std::holds_alternative<StdinInput>(g_config.input) ||
      (g_config.selectiveMode == SelectiveMode::All &&
       !g_config.hasSymbolicRanges) || selectiveInput().isPreloaded()) {
    return;
  }
  const int savedErrno = errno;
  struct stat st {};
  struct pollfd pfd {STDIN_FILENO, POLLIN, 0};
  if (::fstat(STDIN_FILENO, &st) != 0 || !S_ISFIFO(st.st_mode) ||
      ::poll(&pfd, 1, 0) <= 0 || (pfd.revents & POLLHUP) == 0) {
    errno = savedErrno;
    return;
  }

  FileStreamLock fileLock(stdin);
  std::lock_guard<std::recursive_mutex> ioLock(inputIoMutex());
  clearerr(stdin);
  uint8_t bytes[4096];
  while (true) {
    const size_t count = fread(bytes, 1, sizeof(bytes), stdin);
    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
    selectiveInput().ingestBytes(inputOffset, bytes, count);
    for (size_t i = 0; i < count; ++i) {
      _sym_record_input_byte(inputOffset + i, bytes[i]);
    }
    inputOffset += count;
    if (feof(stdin)) {
      selectiveInput().notifyStreamEof();
      break;
    }
    if (ferror(stdin)) {
      std::cerr << "SymCC: failed to finish stdin; pending candidates withheld\n";
      break;
    }
  }
  errno = savedErrno;
}

void initLibcWrappers() {
  std::lock_guard<std::recursive_mutex> ioLock(inputIoMutex());
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  if (std::holds_alternative<StdinInput>(g_config.input)) {
    // Symbolic data comes from standard input.
    inputFileDescriptor.store(0, std::memory_order_release);
    inputOffset = 0;
  }
}

extern "C" {

void *SYM(malloc)(size_t size) {
  auto *result = malloc(size);

  tryAlternative(size, _sym_get_parameter_expression(0), SYM(malloc));

  _sym_set_return_expression(nullptr);
  return result;
}

void *SYM(calloc)(size_t nmemb, size_t size) {
  auto *result = calloc(nmemb, size);

  tryAlternative(nmemb, _sym_get_parameter_expression(0), SYM(calloc));
  tryAlternative(size, _sym_get_parameter_expression(1), SYM(calloc));

  _sym_set_return_expression(nullptr);
  return result;
}

// See comment on lseek and lseek64 below; the same applies to the "off"
// parameter of mmap.

void *SYM(mmap64)(void *addr, size_t len, int prot, int flags, int fildes,
                  uint64_t off) {
  auto *lenExpr = _sym_get_parameter_expression(1);
  void *result = MAP_FAILED;

  if (isSymbolicInputFd(fildes)) {
    std::lock_guard<std::recursive_mutex> ioLock(inputIoMutex());
    result = mmap64(addr, len, prot, flags, fildes, off);
    _sym_set_return_expression(nullptr);
    if (result == MAP_FAILED) // mmap failed
      return result;

    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
    if (isSymbolicInputFd(fildes)) {
      /* Assign input offsets starting at `off` before advancing `inputOffset`. */
      _sym_make_symbolic(result, len, static_cast<size_t>(off));
      inputOffset = off + len;
    } else {
      concretizeShadowIfNeeded(result, len);
    }
  } else {
    result = mmap64(addr, len, prot, flags, fildes, off);
    _sym_set_return_expression(nullptr);
    if (result == MAP_FAILED) // mmap failed
      return result;
    concretizeShadowIfNeeded(result, len);
  }

  tryAlternative(len, lenExpr, SYM(mmap64));

  return result;
}

void *SYM(mmap)(void *addr, size_t len, int prot, int flags, int fildes,
                uint32_t off) {
  return SYM(mmap64)(addr, len, prot, flags, fildes, off);
}

int SYM(open)(const char *path, int oflag, mode_t mode) {
  auto result = open(path, oflag, mode);
  _sym_set_return_expression(nullptr);

  if (result >= 0 && matchesConfiguredInputPath(path)) {
    maybeSetInputFile(path, result);
  }

  return result;
}

ssize_t SYM(read)(int fildes, void *buf, size_t nbyte) {
  tryAlternative(buf, _sym_get_parameter_expression(1), SYM(read));
  tryAlternative(nbyte, _sym_get_parameter_expression(2), SYM(read));

  if (isSymbolicInputFd(fildes)) {
    std::lock_guard<std::recursive_mutex> ioLock(inputIoMutex());
    auto result = read(fildes, buf, nbyte);
    _sym_set_return_expression(nullptr);

    if (result < 0)
      return result;
    if (result == 0) {
      if (nbyte > 0) {
        std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
        if (isSymbolicInputFd(fildes)) {
          selectiveInput().notifyStreamEof();
        }
      }
      return result;
    }

    const bool streamAtEof = checkRawStdinPipeAtEofNonBlocking(fildes);
    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
    if (isSymbolicInputFd(fildes)) {
      if (streamAtEof) {
        selectiveInput().markStreamEofHint();
      }
      // Reading symbolic input.
      _sym_make_symbolic(buf, result, inputOffset);
      inputOffset += result;
    } else {
      concretizeShadowIfNeeded(buf, result);
    }
    return result;
  }

  auto result = read(fildes, buf, nbyte);
  _sym_set_return_expression(nullptr);

  if (result <= 0)
    return result;

  concretizeShadowIfNeeded(buf, result);
  return result;
}

// lseek is a bit tricky because, depending on preprocessor macros, glibc
// defines it to be a function operating on 32-bit values or aliases it to
// lseek64. Therefore, we cannot know in general whether calling lseek in our
// code takes a 32 or a 64-bit offset and whether it returns a 32 or a 64-bit
// result. In fact, since we compile this library against LLVM which requires us
// to compile with "-D_FILE_OFFSET_BITS=64", we happen to know that, for us,
// lseek is an alias to lseek64, but this may change any time. More importantly,
// client code may call one or the other, depending on its preprocessor
// definitions.
//
// Therefore, we define symbolic versions of both lseek and lseek64, but
// internally we only use lseek64 because it's the only one on whose
// availability we can rely.

uint64_t SYM(lseek64)(int fd, uint64_t offset, int whence) {
  auto *offsetExpr = _sym_get_parameter_expression(1);
  if (isSymbolicInputFd(fd)) {
    std::lock_guard<std::recursive_mutex> ioLock(inputIoMutex());
    auto result = lseek64(fd, offset, whence);
    _sym_set_return_expression(nullptr);
    if (result == (off_t)-1)
      return result;

    if (whence == SEEK_SET)
      _sym_set_return_expression(offsetExpr);

    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
    if (isSymbolicInputFd(fd)) {
      inputOffset = result;
    }
    return result;
  }

  auto result = lseek64(fd, offset, whence);
  _sym_set_return_expression(nullptr);
  if (result == (off_t)-1)
    return result;

  if (whence == SEEK_SET)
    _sym_set_return_expression(offsetExpr);

  return result;
}

uint32_t SYM(lseek)(int fd, uint32_t offset, int whence) {
  uint64_t result = SYM(lseek64)(fd, offset, whence);

  // Perform the same overflow check as glibc in the 32-bit version of lseek.

  auto result32 = (uint32_t)result;
  if (result == result32)
    return result32;

  errno = EOVERFLOW;
  return (uint32_t)-1;
}

FILE *SYM(fopen)(const char *pathname, const char *mode) {
  auto *result = fopen(pathname, mode);
  _sym_set_return_expression(nullptr);

  if (result != nullptr && matchesConfiguredInputPath(pathname)) {
    const int fd = fileno(result);
    maybeSetInputFile(pathname, fd);
  }

  return result;
}

FILE *SYM(fopen64)(const char *pathname, const char *mode) {
  auto *result = fopen64(pathname, mode);
  _sym_set_return_expression(nullptr);

  if (result != nullptr && matchesConfiguredInputPath(pathname)) {
    const int fd = fileno(result);
    maybeSetInputFile(pathname, fd);
  }

  return result;
}

size_t SYM(fread)(void *ptr, size_t size, size_t nmemb, FILE *stream) {
  tryAlternative(ptr, _sym_get_parameter_expression(0), SYM(fread));
  tryAlternative(size, _sym_get_parameter_expression(1), SYM(fread));
  tryAlternative(nmemb, _sym_get_parameter_expression(2), SYM(fread));

  if (isSymbolicInputStream(stream)) {
    FileStreamLock fileLock(stream);
    const int fd = fileno(stream);
    std::lock_guard<std::recursive_mutex> ioLock(inputIoMutex());
    auto result = fread(ptr, size, nmemb, stream);
    const bool hitEof = (feof(stream) != 0);
    _sym_set_return_expression(nullptr);

    if (result == 0 || size == 0) {
      if (size > 0 && nmemb > 0 && hitEof) {
        std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
        if (isSymbolicInputFd(fd)) {
          selectiveInput().notifyStreamEof();
        }
      }
      return result;
    }

    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
    if (isSymbolicInputFd(fd)) {
      if (hitEof) {
        selectiveInput().markStreamEofHint();
      }
      // Reading symbolic input.
      _sym_make_symbolic(ptr, result * size, inputOffset);
      inputOffset += result * size;
    } else {
      concretizeShadowIfNeeded(ptr, result * size);
    }
    return result;
  }

  auto result = fread(ptr, size, nmemb, stream);
  _sym_set_return_expression(nullptr);

  if (result == 0 || size == 0)
    return result;

  concretizeShadowIfNeeded(ptr, result * size);
  return result;
}

char *SYM(fgets)(char *str, int n, FILE *stream) {
  auto *strExpr = _sym_get_parameter_expression(0);
  tryAlternative(str, strExpr, SYM(fgets));
  tryAlternative(n, _sym_get_parameter_expression(1), SYM(fgets));

  if (isSymbolicInputStream(stream)) {
    FileStreamLock fileLock(stream);
    const int fd = fileno(stream);
    std::lock_guard<std::recursive_mutex> ioLock(inputIoMutex());
    auto result = fgets(str, n, stream);
    const bool hitEof = (feof(stream) != 0);
    _sym_set_return_expression(strExpr);

    if (result == nullptr) {
      if (n > 1 && hitEof) {
        std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
        if (isSymbolicInputFd(fd)) {
          selectiveInput().notifyStreamEof();
        }
      }
      return result;
    }

    const auto length = sizeof(char) * strlen(str);
    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
    if (isSymbolicInputFd(fd)) {
      if (hitEof) {
        selectiveInput().markStreamEofHint();
      }
      // Reading symbolic input.
      _sym_make_symbolic(str, length, inputOffset);
      inputOffset += length;
    } else {
      concretizeShadowIfNeeded(str, length);
    }
    return result;
  }

  auto result = fgets(str, n, stream);
  _sym_set_return_expression(strExpr);

  if (result == nullptr)
    return result;

  const auto length = sizeof(char) * strlen(str);
  concretizeShadowIfNeeded(str, length);
  return result;
}

void SYM(rewind)(FILE *stream) {
  if (isSymbolicInputStream(stream)) {
    FileStreamLock fileLock(stream);
    const int fd = fileno(stream);
    std::lock_guard<std::recursive_mutex> ioLock(inputIoMutex());
    rewind(stream);
    _sym_set_return_expression(nullptr);

    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
    if (isSymbolicInputFd(fd)) {
      inputOffset = 0;
    }
    return;
  }

  rewind(stream);
  _sym_set_return_expression(nullptr);
}

int SYM(fseek)(FILE *stream, long offset, int whence) {
  tryAlternative(offset, _sym_get_parameter_expression(1), SYM(fseek));

  if (isSymbolicInputStream(stream)) {
    FileStreamLock fileLock(stream);
    const int fd = fileno(stream);
    std::lock_guard<std::recursive_mutex> ioLock(inputIoMutex());
    auto result = fseek(stream, offset, whence);
    _sym_set_return_expression(nullptr);
    if (result == -1)
      return result;

    auto pos = ftell(stream);
    if (pos == -1)
      return -1;

    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
    if (isSymbolicInputFd(fd)) {
      inputOffset = pos;
    }
    return result;
  }

  auto result = fseek(stream, offset, whence);
  _sym_set_return_expression(nullptr);
  return result;
}

int SYM(fseeko)(FILE *stream, off_t offset, int whence) {
  tryAlternative(offset, _sym_get_parameter_expression(1), SYM(fseeko));

  if (isSymbolicInputStream(stream)) {
    FileStreamLock fileLock(stream);
    const int fd = fileno(stream);
    std::lock_guard<std::recursive_mutex> ioLock(inputIoMutex());
    auto result = fseeko(stream, offset, whence);
    _sym_set_return_expression(nullptr);
    if (result == -1)
      return result;

    auto pos = ftello(stream);
    if (pos == -1)
      return -1;

    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
    if (isSymbolicInputFd(fd)) {
      inputOffset = pos;
    }
    return result;
  }

  auto result = fseeko(stream, offset, whence);
  _sym_set_return_expression(nullptr);
  return result;
}

int SYM(fseeko64)(FILE *stream, uint64_t offset, int whence) {
  tryAlternative(offset, _sym_get_parameter_expression(1), SYM(fseeko64));

  if (isSymbolicInputStream(stream)) {
    FileStreamLock fileLock(stream);
    const int fd = fileno(stream);
    std::lock_guard<std::recursive_mutex> ioLock(inputIoMutex());
    auto result = fseeko64(stream, offset, whence);
    _sym_set_return_expression(nullptr);
    if (result == -1)
      return result;

    auto pos = ftello64(stream);
    if (pos == -1)
      return -1;

    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
    if (isSymbolicInputFd(fd)) {
      inputOffset = pos;
    }
    return result;
  }

  auto result = fseeko64(stream, offset, whence);
  _sym_set_return_expression(nullptr);
  return result;
}

int SYM(getc)(FILE *stream) {
  if (isSymbolicInputStream(stream)) {
    FileStreamLock fileLock(stream);
    const int fd = fileno(stream);
    std::lock_guard<std::recursive_mutex> ioLock(inputIoMutex());
    auto result = getc(stream);
    if (result == EOF) {
      if (feof(stream) != 0) {
        std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
        if (isSymbolicInputFd(fd)) {
          selectiveInput().notifyStreamEof();
        }
      }
      _sym_set_return_expression(nullptr);
      return result;
    }

    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
    if (isSymbolicInputFd(fd))
      _sym_set_return_expression(
          symbolizeSingleInputByteLocked(static_cast<uint8_t>(result)));
    else
      _sym_set_return_expression(nullptr);
    return result;
  }

  auto result = getc(stream);
  _sym_set_return_expression(nullptr);
  return result;
}

int SYM(fgetc)(FILE *stream) {
  if (isSymbolicInputStream(stream)) {
    FileStreamLock fileLock(stream);
    const int fd = fileno(stream);
    std::lock_guard<std::recursive_mutex> ioLock(inputIoMutex());
    auto result = fgetc(stream);
    if (result == EOF) {
      if (feof(stream) != 0) {
        std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
        if (isSymbolicInputFd(fd)) {
          selectiveInput().notifyStreamEof();
        }
      }
      _sym_set_return_expression(nullptr);
      return result;
    }

    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
    if (isSymbolicInputFd(fd))
      _sym_set_return_expression(
          symbolizeSingleInputByteLocked(static_cast<uint8_t>(result)));
    else
      _sym_set_return_expression(nullptr);
    return result;
  }

  auto result = fgetc(stream);
  _sym_set_return_expression(nullptr);
  return result;
}

int SYM(getchar)(void) { return SYM(getc)(stdin); }

int SYM(ungetc)(int c, FILE *stream) {
  auto *cExpr = _sym_get_parameter_expression(0);
  if (isSymbolicInputStream(stream)) {
    FileStreamLock fileLock(stream);
    const int fd = fileno(stream);
    std::lock_guard<std::recursive_mutex> ioLock(inputIoMutex());
    auto result = ungetc(c, stream);
    _sym_set_return_expression(cExpr);

    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
    if (isSymbolicInputFd(fd) && result != EOF && inputOffset > 0)
      inputOffset--;
    return result;
  }

  auto result = ungetc(c, stream);
  _sym_set_return_expression(cExpr);
  return result;
}

void *SYM(memcpy)(void *dest, const void *src, size_t n) {
  auto *result = memcpy(dest, src, n);

  tryAlternative(dest, _sym_get_parameter_expression(0), SYM(memcpy));
  tryAlternative(src, _sym_get_parameter_expression(1), SYM(memcpy));
  tryAlternative(n, _sym_get_parameter_expression(2), SYM(memcpy));

  _sym_memcpy(static_cast<uint8_t *>(dest), static_cast<const uint8_t *>(src),
              n);
  _sym_set_return_expression(_sym_get_parameter_expression(0));
  return result;
}

void *SYM(memset)(void *s, int c, size_t n) {
  auto *result = memset(s, c, n);

  tryAlternative(s, _sym_get_parameter_expression(0), SYM(memset));
  tryAlternative(n, _sym_get_parameter_expression(2), SYM(memset));

  _sym_memset(static_cast<uint8_t *>(s), _sym_get_parameter_expression(1), n);
  _sym_set_return_expression(_sym_get_parameter_expression(0));
  return result;
}

void SYM(bzero)(void *s, size_t n) {
  bzero(s, n);

  // No return value, hence no corresponding expression.
  _sym_set_return_expression(nullptr);

  tryAlternative(s, _sym_get_parameter_expression(0), SYM(bzero));
  tryAlternative(n, _sym_get_parameter_expression(1), SYM(bzero));

  if (!g_has_symbolic_shadow.load(std::memory_order_acquire))
    return;

  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  if (isConcrete(s, n))
    return;

  // Concretize the memory region, which now is all zeros.
  ReadWriteShadow shadow(s, n);
  std::fill(shadow.begin(), shadow.end(), nullptr);
}

void *SYM(memmove)(void *dest, const void *src, size_t n) {
  tryAlternative(dest, _sym_get_parameter_expression(0), SYM(memmove));
  tryAlternative(src, _sym_get_parameter_expression(1), SYM(memmove));
  tryAlternative(n, _sym_get_parameter_expression(2), SYM(memmove));

  auto *result = memmove(dest, src, n);
  _sym_memmove(static_cast<uint8_t *>(dest), static_cast<const uint8_t *>(src),
               n);

  _sym_set_return_expression(_sym_get_parameter_expression(0));
  return result;
}

void SYM(bcopy)(const void *src, void *dest, size_t n) {
  tryAlternative(src, _sym_get_parameter_expression(0), SYM(bcopy));
  tryAlternative(dest, _sym_get_parameter_expression(1), SYM(bcopy));
  tryAlternative(n, _sym_get_parameter_expression(2), SYM(bcopy));

  bcopy(src, dest, n);

  // bcopy is mostly equivalent to memmove, so we can use our symbolic version
  // of memmove to copy any symbolic expressions over to the destination.
  _sym_memmove(static_cast<uint8_t *>(dest), static_cast<const uint8_t *>(src),
               n);

  // void function, so there is no return value and hence no expression for it.
  _sym_set_return_expression(nullptr);
}

char *SYM(strncpy)(char *dest, const char *src, size_t n) {
  tryAlternative(dest, _sym_get_parameter_expression(0), SYM(strncpy));
  tryAlternative(src, _sym_get_parameter_expression(1), SYM(strncpy));
  tryAlternative(n, _sym_get_parameter_expression(2), SYM(strncpy));

  auto *result = strncpy(dest, src, n);
  _sym_set_return_expression(nullptr);

  if (!g_has_symbolic_shadow.load(std::memory_order_acquire))
    return result;

  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  size_t srcLen = strnlen(src, n);
  size_t copied = std::min(n, srcLen);
  if (isConcrete(src, copied) && isConcrete(dest, n))
    return result;

  auto srcShadow = ReadOnlyShadow(src, copied);
  auto destShadow = ReadWriteShadow(dest, n);

  std::copy(srcShadow.begin(), srcShadow.end(), destShadow.begin());
  if (copied < n) {
    ReadWriteShadow destRestShadow(dest + copied, n - copied);
    std::fill(destRestShadow.begin(), destRestShadow.end(), nullptr);
  }

  return result;
}

const char *SYM(strchr)(const char *s, int c) {
  tryAlternative(s, _sym_get_parameter_expression(0), SYM(strchr));
  tryAlternative(c, _sym_get_parameter_expression(1), SYM(strchr));

  auto *result = strchr(s, c);
  _sym_set_return_expression(nullptr);

  auto *cExpr = _sym_get_parameter_expression(1);
  if (cExpr == nullptr && !g_has_symbolic_shadow.load(std::memory_order_acquire))
    return result;

  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  if (isConcrete(s, result != nullptr ? (result - s) : strlen(s)) &&
      cExpr == nullptr)
    return result;

  if (cExpr == nullptr)
    cExpr = _sym_build_integer(c, 8);
  else
    cExpr = _sym_build_trunc(cExpr, 8);

  size_t length = result != nullptr ? (result - s) : strlen(s);
  auto shadow = ReadOnlyShadow(s, length);
  auto shadowIt = shadow.begin();
  for (size_t i = 0; i < length; i++) {
    _sym_push_path_constraint(
        _sym_build_not_equal(
            (*shadowIt != nullptr) ? *shadowIt : _sym_build_integer(s[i], 8),
            cExpr),
        /*taken*/ 1, reinterpret_cast<uintptr_t>(SYM(strchr)));
    ++shadowIt;
  }

  return result;
}

int SYM(memcmp)(const void *a, const void *b, size_t n) {
  tryAlternative(a, _sym_get_parameter_expression(0), SYM(memcmp));
  tryAlternative(b, _sym_get_parameter_expression(1), SYM(memcmp));
  tryAlternative(n, _sym_get_parameter_expression(2), SYM(memcmp));

  auto result = memcmp(a, b, n);
  _sym_set_return_expression(nullptr);

  if (!g_has_symbolic_shadow.load(std::memory_order_acquire))
    return result;

  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  if (isConcrete(a, n) && isConcrete(b, n))
    return result;

  auto aShadowIt = ReadOnlyShadow(a, n).begin_non_null();
  auto bShadowIt = ReadOnlyShadow(b, n).begin_non_null();
  auto *allEqual = _sym_build_equal(*aShadowIt, *bShadowIt);
  for (size_t i = 1; i < n; i++) {
    ++aShadowIt;
    ++bShadowIt;
    allEqual =
        _sym_build_bool_and(allEqual, _sym_build_equal(*aShadowIt, *bShadowIt));
  }

  _sym_push_path_constraint(allEqual, result == 0,
                            reinterpret_cast<uintptr_t>(SYM(memcmp)));
  return result;
}

int SYM(bcmp)(const void *a, const void *b, size_t n) {
  tryAlternative(a, _sym_get_parameter_expression(0), SYM(bcmp));
  tryAlternative(b, _sym_get_parameter_expression(1), SYM(bcmp));
  tryAlternative(n, _sym_get_parameter_expression(2), SYM(bcmp));

  auto result = bcmp(a, b, n);

  // bcmp returns zero if the input regions are equal and an unspecified
  // non-zero value otherwise. Instead of expressing this symbolically, we
  // directly ask the solver for an alternative solution (assuming that the
  // result is used for a conditional branch later), and return a concrete
  // value.
  _sym_set_return_expression(nullptr);

  // The result of the comparison depends on whether the input regions are equal
  // byte by byte. Construct the corresponding expression, but only if there is
  // at least one symbolic byte in either of the regions; otherwise, the result
  // is concrete.

  if (!g_has_symbolic_shadow.load(std::memory_order_acquire))
    return result;

  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  if (isConcrete(a, n) && isConcrete(b, n))
    return result;

  auto aShadowIt = ReadOnlyShadow(a, n).begin_non_null();
  auto bShadowIt = ReadOnlyShadow(b, n).begin_non_null();
  auto *allEqual = _sym_build_equal(*aShadowIt, *bShadowIt);
  for (size_t i = 1; i < n; i++) {
    ++aShadowIt;
    ++bShadowIt;
    allEqual =
        _sym_build_bool_and(allEqual, _sym_build_equal(*aShadowIt, *bShadowIt));
  }

  _sym_push_path_constraint(allEqual, result == 0,
                            reinterpret_cast<uintptr_t>(SYM(bcmp)));
  return result;
}

uint32_t SYM(ntohl)(uint32_t netlong) {
  auto netlongExpr = _sym_get_parameter_expression(0);
  auto result = ntohl(netlong);

  if (netlongExpr == nullptr) {
    _sym_set_return_expression(nullptr);
    return result;
  }

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  _sym_set_return_expression(_sym_build_bswap(netlongExpr));
#elif __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
  _sym_set_return_expression(netlongExpr);
#else
#error Unsupported __BYTE_ORDER__
#endif

  return result;
}
}
