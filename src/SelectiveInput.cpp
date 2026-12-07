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
// along with the SymCC runtime. If not, see <https://www.gnu.org/licenses/>.

#include "SelectiveInput.h"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <limits>
#include <mutex>
#include <sstream>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <variant>

#include "Runtime.h"
#include "Shadow.h"

namespace {

constexpr size_t kMaxPreloadBytes = 16U * 1024U * 1024U; // 16 MiB
constexpr size_t kMaxDst1Responses = 16U;

uint16_t readU16LE(const uint8_t *p) {
  return static_cast<uint16_t>(p[0]) |
         (static_cast<uint16_t>(p[1]) << 8U);
}

uint16_t readU16BE(const uint8_t *p) {
  return (static_cast<uint16_t>(p[0]) << 8U) |
         static_cast<uint16_t>(p[1]);
}

bool skipDnsName(const uint8_t *pkt, size_t len, size_t *posIo) {
  size_t pos = *posIo;
  size_t steps = 0;
  while (pos < len && steps < len) {
    const uint8_t label = pkt[pos];
    if (label == 0) {
      *posIo = pos + 1;
      return true;
    }
    const uint8_t tag = label & 0xC0U;
    if (tag == 0xC0U) {
      if (pos + 2 > len) {
        return false;
      }
      *posIo = pos + 2;
      return true;
    }
    if (tag != 0) {
      return false;
    }
    const size_t labelLen = static_cast<size_t>(label);
    if (labelLen > 63U || pos + 1U + labelLen > len) {
      return false;
    }
    pos += 1U + labelLen;
    ++steps;
  }
  return false;
}

bool indexSelected(const std::vector<size_t> &filter, size_t idx) {
  if (filter.empty()) {
    return true;
  }
  return std::binary_search(filter.begin(), filter.end(), idx);
}

enum class Dst1ParseStatus {
  Ok,
  NeedMoreData,
  Invalid,
};

struct Dst1ParseResult {
  Dst1ParseStatus status = Dst1ParseStatus::Invalid;
  std::vector<ByteRange> intervals;
  std::string error;
};

Dst1ParseResult parseDst1Intervals(const uint8_t *buf, size_t len,
                                   SelectiveMode mode,
                                   const std::vector<size_t> &indexFilter,
                                   bool eofKnown) {
  Dst1ParseResult out;
  if (len < 4) {
    if (eofKnown) {
      out.error = "input_shorter_than_dst1_magic";
      return out;
    }
    out.status = Dst1ParseStatus::NeedMoreData;
    return out;
  }

  if (std::memcmp(buf, "DST1", 4) != 0) {
    out.error = "invalid_dst1_magic";
    return out;
  }

  if (len < 10) {
    if (eofKnown) {
      out.error = "truncated_dst1_header";
      return out;
    }
    out.status = Dst1ParseStatus::NeedMoreData;
    return out;
  }

  const size_t respCount = static_cast<size_t>(buf[4]);
  const uint8_t reserved = buf[5];
  if (reserved != 0) {
    out.error = "invalid_dst1_reserved_byte";
    return out;
  }
  if (respCount == 0 || respCount > kMaxDst1Responses) {
    out.error = "invalid_dst1_response_count";
    return out;
  }

  const size_t headerLen = 10U + 2U * respCount;
  if (len < headerLen) {
    if (eofKnown) {
      out.error = "truncated_dst1_length_table";
      return out;
    }
    out.status = Dst1ParseStatus::NeedMoreData;
    return out;
  }

  const size_t clientQueryLen = static_cast<size_t>(readU16LE(buf + 6));
  const size_t postCheckQueryLen = static_cast<size_t>(readU16LE(buf + 8));
  if (clientQueryLen == 0) {
    out.error = "empty_dst1_client_query";
    return out;
  }

  size_t expectedTotal = headerLen;
  if (expectedTotal > kMaxPreloadBytes ||
      clientQueryLen > kMaxPreloadBytes - expectedTotal) {
    out.error = "dst1_length_overflow";
    return out;
  }
  expectedTotal += clientQueryLen;

  std::vector<ByteRange> responseSpans;
  responseSpans.reserve(respCount);
  for (size_t i = 0; i < respCount; ++i) {
    const size_t rlen = static_cast<size_t>(readU16LE(buf + 10U + 2U * i));
    if (rlen == 0) {
      out.error = "empty_dst1_response";
      return out;
    }
    if (rlen > kMaxPreloadBytes - expectedTotal) {
      out.error = "dst1_response_length_overflow";
      return out;
    }
    responseSpans.push_back(ByteRange{expectedTotal, expectedTotal + rlen});
    expectedTotal += rlen;
  }

  if (postCheckQueryLen > kMaxPreloadBytes - expectedTotal) {
    out.error = "dst1_post_check_length_overflow";
    return out;
  }
  expectedTotal += postCheckQueryLen;

  if (len < expectedTotal) {
    if (eofKnown) {
      out.error = "truncated_dst1_payload";
      return out;
    }
    out.status = Dst1ParseStatus::NeedMoreData;
    return out;
  }
  if (len != expectedTotal) {
    out.error = "dst1_length_mismatch";
    return out;
  }

  for (size_t idx = 0; idx < responseSpans.size(); ++idx) {
    const size_t respStart = responseSpans[idx].start;
    const size_t respEnd = responseSpans[idx].end;
    const size_t respLen = respEnd - respStart;
    const uint8_t *resp = buf + respStart;

    if (respLen < 12U) {
      out.error = "response_shorter_than_dns_header";
      return out;
    }

    const bool selected = indexSelected(indexFilter, idx);
    if (mode == SelectiveMode::Dst1ResponseFull) {
      if (selected) {
        out.intervals.push_back(ByteRange{respStart, respEnd});
      }
      continue;
    }

    const uint16_t qdcount = readU16BE(resp + 4);
    const uint16_t ancount = readU16BE(resp + 6);
    const uint16_t nscount = readU16BE(resp + 8);
    const uint16_t arcount = readU16BE(resp + 10);

    size_t pos = 12U;
    for (uint16_t q = 0; q < qdcount; ++q) {
      if (!skipDnsName(resp, respLen, &pos) || pos + 4U > respLen) {
        out.error = "malformed_dns_question";
        return out;
      }
      pos += 4U;
    }

    if (mode == SelectiveMode::Dst1ResponseSections) {
      if (selected && pos < respLen) {
        out.intervals.push_back(ByteRange{respStart + pos, respEnd});
      }
      continue;
    }

    // Dst1ResponseRdata
    const size_t totalRRs = static_cast<size_t>(ancount) +
                            static_cast<size_t>(nscount) +
                            static_cast<size_t>(arcount);
    if (totalRRs > respLen) {
      out.error = "excessive_dns_rr_count";
      return out;
    }

    for (size_t rr = 0; rr < totalRRs; ++rr) {
      if (!skipDnsName(resp, respLen, &pos) || pos + 10U > respLen) {
        out.error = "malformed_dns_rr_header";
        return out;
      }
      const size_t rdlength = static_cast<size_t>(readU16BE(resp + pos + 8));
      const size_t rdataStart = pos + 10U;
      if (rdlength > respLen - rdataStart) {
        out.error = "truncated_dns_rdata";
        return out;
      }
      if (selected && rdlength > 0) {
        out.intervals.push_back(
            ByteRange{respStart + rdataStart,
                      respStart + rdataStart + rdlength});
      }
      pos = rdataStart + rdlength;
    }

    if (pos != respLen) {
      out.error = "trailing_bytes_after_dns_rrs";
      return out;
    }
  }

  out.status = Dst1ParseStatus::Ok;
  return out;
}

std::vector<ByteRange> intersectIntervals(const std::vector<ByteRange> &a,
                                          const std::vector<ByteRange> &b) {
  std::vector<ByteRange> result;
  size_t i = 0;
  size_t j = 0;
  while (i < a.size() && j < b.size()) {
    const size_t start = std::max(a[i].start, b[j].start);
    const size_t end = std::min(a[i].end, b[j].end);
    if (start < end) {
      if (result.empty() || start > result.back().end) {
        result.push_back(ByteRange{start, end});
      } else {
        result.back().end = std::max(result.back().end, end);
      }
    }
    if (a[i].end < b[j].end) {
      ++i;
    } else {
      ++j;
    }
  }
  return result;
}

const char *selectiveModeName(SelectiveMode mode) {
  switch (mode) {
  case SelectiveMode::All:
    return "all";
  case SelectiveMode::Dst1ResponseRdata:
    return "dst1_response_rdata";
  case SelectiveMode::Dst1ResponseSections:
    return "dst1_response_sections";
  case SelectiveMode::Dst1ResponseFull:
    return "dst1_response_full";
  default:
    return "unknown";
  }
}

bool writeAllPosix(int fd, const char *data, size_t len) {
  size_t written = 0;
  while (written < len) {
    const ssize_t n = ::write(fd, data + written, len - written);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (n == 0) {
      return false;
    }
    written += static_cast<size_t>(n);
  }
  return true;
}

std::string jsonEscape(const std::string &s) {
  std::ostringstream oss;
  for (unsigned char c : s) {
    switch (c) {
    case '"':
      oss << "\\\"";
      break;
    case '\\':
      oss << "\\\\";
      break;
    case '\n':
      oss << "\\n";
      break;
    case '\r':
      oss << "\\r";
      break;
    case '\t':
      oss << "\\t";
      break;
    default:
      oss << static_cast<char>(c);
      break;
    }
  }
  return oss.str();
}

} // namespace

SelectiveInput &selectiveInput() {
  static auto *instance = new SelectiveInput();
  return *instance;
}

void initSelectiveInput() { selectiveInput().initialize(); }

extern "C" void _sym_flush_selective_stats(void) {
  if (g_config.selectiveStatsFile.empty()) {
    return;
  }
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  selectiveInput().flushStatsIfEnabled(true);
}

void SelectiveInput::initialize() {
  if (initialized_) {
    return;
  }
  initialized_ = true;

  if (!g_config.selectiveStatsFile.empty()) {
    std::atexit(_sym_flush_selective_stats);
    dirty_ = true;
  }

  if (std::holds_alternative<NoInput>(g_config.input)) {
    return;
  }

  if (g_config.selectiveMode != SelectiveMode::All ||
      g_config.hasSymbolicRanges) {
    if (auto *fileCfg = std::get_if<FileInput>(&g_config.input)) {
      preloadPathLockedFree(fileCfg->fileName, -1);
    } else if (std::holds_alternative<StdinInput>(g_config.input)) {
      struct stat st {};
      if (::fstat(STDIN_FILENO, &st) == 0) {
        if (S_ISREG(st.st_mode)) {
          preloadPathLockedFree("", STDIN_FILENO);
        } else if ((S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode)) &&
                   !::isatty(STDIN_FILENO)) {
          spoolAndPreloadPipeStdinLockedFree();
        }
      }
    }
  }

  computeFinalIntervals();
  flushStatsIfEnabled(true);
}

void SelectiveInput::preloadFileIfUnloaded(const char *path) {
  if ((g_config.selectiveMode == SelectiveMode::All &&
       !g_config.hasSymbolicRanges) ||
      path == nullptr || *path == '\0') {
    return;
  }

  {
    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
    if (preloadedAttempted_ || dst1Resolved_ || dst1Failed_) {
      return;
    }
  }

  preloadPathLockedFree(path, -1);
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  computeFinalIntervals();
  seedPreloadedBytesToSolverLocked();
  flushStatsIfEnabled(false);
}

void SelectiveInput::seedPreloadedBytesToSolver() {
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  seedPreloadedBytesToSolverLocked();
}

void SelectiveInput::seedPreloadedBytesToSolverLocked() {
  if (!preloaded_ || seededToSolver_ || buffer_.empty()) {
    return;
  }
  for (size_t i = 0; i < buffer_.size(); ++i) {
    _sym_record_input_byte(i, buffer_[i]);
  }
  seededToSolver_ = true;
}

void SelectiveInput::spoolAndPreloadPipeStdinLockedFree() {
  int spoolFd = -1;
#ifdef SYS_memfd_create
  spoolFd = static_cast<int>(::syscall(SYS_memfd_create, "symcc_stdin_spool", 0U));
#endif
  if (spoolFd < 0) {
    char tmpl[] = "/tmp/symcc_stdin_spool_XXXXXX";
    spoolFd = ::mkstemp(tmpl);
    if (spoolFd >= 0) {
      ::unlink(tmpl);
    }
  }
  if (spoolFd < 0) {
    return;
  }

  std::vector<uint8_t> data;
  uint8_t chunk[65536];
  bool tooLarge = false;
  bool ioErr = false;

  while (true) {
    const ssize_t n = ::read(STDIN_FILENO, chunk, sizeof(chunk));
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      ioErr = true;
      break;
    }
    if (n == 0) {
      break;
    }
    const size_t count = static_cast<size_t>(n);
    if (!writeAllPosix(spoolFd, reinterpret_cast<const char *>(chunk), count)) {
      ioErr = true;
      break;
    }
    if (!tooLarge) {
      if (data.size() + count > kMaxPreloadBytes) {
        tooLarge = true;
        data.clear();
      } else {
        data.insert(data.end(), chunk, chunk + count);
      }
    }
  }

  if (::lseek(spoolFd, 0, SEEK_SET) != 0 ||
      ::dup2(spoolFd, STDIN_FILENO) != STDIN_FILENO) {
    ::close(spoolFd);
    return;
  }
  ::close(spoolFd);

  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  preloadedAttempted_ = true;
  resolveStaticOrPreloaded(std::move(data), true, tooLarge, ioErr);
}

void SelectiveInput::preloadPathLockedFree(const std::string &path,
                                           int fdOverride) {
  int fd = fdOverride;
  bool shouldClose = false;
  if (fd < 0) {
    fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) {
      return;
    }
    shouldClose = true;
  }

  struct stat st {};
  if (::fstat(fd, &st) != 0) {
    if (shouldClose) {
      ::close(fd);
    }
    return;
  }

  if (st.st_size < 0 || static_cast<size_t>(st.st_size) > kMaxPreloadBytes) {
    if (shouldClose) {
      ::close(fd);
    }
    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
    preloadedAttempted_ = true;
    resolveStaticOrPreloaded({}, true, true, false);
    return;
  }

  const size_t targetSize = static_cast<size_t>(st.st_size);
  std::vector<uint8_t> data(targetSize);
  size_t totalRead = 0;
  bool ioErr = false;

  while (totalRead < targetSize) {
    const ssize_t n =
        (fdOverride >= 0)
            ? ::pread(fd, data.data() + totalRead, targetSize - totalRead,
                      static_cast<off_t>(totalRead))
            : ::read(fd, data.data() + totalRead, targetSize - totalRead);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      ioErr = true;
      break;
    }
    if (n == 0) {
      break;
    }
    totalRead += static_cast<size_t>(n);
  }

  if (shouldClose) {
    ::close(fd);
  }

  data.resize(totalRead);
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  preloadedAttempted_ = true;
  resolveStaticOrPreloaded(std::move(data), true, false, ioErr);
}

void SelectiveInput::resolveStaticOrPreloaded(std::vector<uint8_t> bytes,
                                              bool preloaded, bool tooLarge,
                                              bool readError) {
  preloaded_ = preloaded;
  preloadedSize_ = bytes.size();
  dirty_ = true;

  if (tooLarge) {
    if (g_config.selectiveMode != SelectiveMode::All) {
      dst1Failed_ = true;
      parseError_ = "input_exceeds_16mib_preload_limit";
      warnOnce("input exceeds 16 MiB limit for DST1 selective mode; "
               "failing closed to concrete");
    }
    return;
  }
  if (readError) {
    if (g_config.selectiveMode != SelectiveMode::All) {
      dst1Failed_ = true;
      parseError_ = "preload_read_error";
      warnOnce("failed reading input for DST1 selective mode; failing closed to "
               "concrete");
    }
    return;
  }

  buffer_ = std::move(bytes);
  contiguousBufferLen_ = buffer_.size();

  if (g_config.selectiveMode == SelectiveMode::All) {
    return;
  }

  const Dst1ParseResult res =
      parseDst1Intervals(buffer_.data(), buffer_.size(), g_config.selectiveMode,
                         g_config.selectiveResponseIndices, true);
  if (res.status == Dst1ParseStatus::Ok) {
    dst1Resolved_ = true;
    dst1Failed_ = false;
    parseError_.clear();
    dst1Intervals_.clear();
    for (const auto &iv : res.intervals) {
      addMergedInterval(dst1Intervals_, iv.start, iv.end);
    }
    if (g_config.selectiveDebug) {
      std::cerr << "[selective-debug] DST1 preloaded mode="
                << selectiveModeName(g_config.selectiveMode)
                << " size=" << buffer_.size()
                << " dst1_intervals=" << dst1Intervals_.size() << std::endl;
    }
  } else {
    dst1Failed_ = true;
    dst1Resolved_ = false;
    dst1Intervals_.clear();
    parseError_ = res.error.empty() ? "invalid_dst1_input" : res.error;
    warnOnce("invalid/truncated DST1 input (" + parseError_ +
             "); failing closed to concrete");
  }
}

void SelectiveInput::tryResolveBufferedDst1() {
  if (dst1Resolved_ || dst1Failed_ ||
      g_config.selectiveMode == SelectiveMode::All) {
    return;
  }

  const Dst1ParseResult res =
      parseDst1Intervals(buffer_.data(), contiguousBufferLen_,
                         g_config.selectiveMode,
                         g_config.selectiveResponseIndices, false);
  if (res.status == Dst1ParseStatus::NeedMoreData) {
    return;
  }

  dirty_ = true;
  if (res.status == Dst1ParseStatus::Ok) {
    dst1Resolved_ = true;
    dst1Intervals_.clear();
    for (const auto &iv : res.intervals) {
      addMergedInterval(dst1Intervals_, iv.start, iv.end);
    }
    computeFinalIntervals();
    if (g_config.selectiveDebug) {
      std::cerr << "[selective-debug] DST1 stream resolved mode="
                << selectiveModeName(g_config.selectiveMode)
                << " size=" << contiguousBufferLen_
                << " dst1_intervals=" << dst1Intervals_.size() << std::endl;
    }
  } else {
    dst1Failed_ = true;
    dst1Intervals_.clear();
    parseError_ = res.error.empty() ? "invalid_dst1_input" : res.error;
    computeFinalIntervals();
    warnOnce("invalid DST1 input (" + parseError_ +
             "); failing closed to concrete");
  }
}

void SelectiveInput::computeFinalIntervals() {
  if (g_config.selectiveMode == SelectiveMode::All) {
    if (g_config.hasSymbolicRanges) {
      resolvedIntervals_ = g_config.symbolicRanges;
    } else {
      resolvedIntervals_.clear();
    }
    return;
  }

  if (!dst1Resolved_) {
    resolvedIntervals_.clear();
    return;
  }

  if (g_config.hasSymbolicRanges) {
    resolvedIntervals_ =
        intersectIntervals(dst1Intervals_, g_config.symbolicRanges);
  } else {
    resolvedIntervals_ = dst1Intervals_;
  }
}

void SelectiveInput::ingestBytes(size_t offset, const void *data,
                                 size_t length) {
  if (length == 0 || data == nullptr) {
    return;
  }

  const size_t end =
      (length > std::numeric_limits<size_t>::max() - offset)
          ? std::numeric_limits<size_t>::max()
          : offset + length;
  addMergedInterval(ingestedIntervals_, offset, end);
  dirty_ = true;

  if (g_config.selectiveMode != SelectiveMode::All && !preloaded_ &&
      !dst1Resolved_ && !dst1Failed_) {
    if (end <= kMaxPreloadBytes) {
      const uint8_t *bytes = static_cast<const uint8_t *>(data);
      if (offset <= contiguousBufferLen_) {
        if (end > buffer_.size()) {
          buffer_.resize(end, 0);
        }
        std::memcpy(buffer_.data() + offset, bytes, length);
        if (end > contiguousBufferLen_) {
          contiguousBufferLen_ = end;
        }
        tryResolveBufferedDst1();
      }
    } else {
      dst1Failed_ = true;
      parseError_ = "input_exceeds_16mib_stream_limit";
      computeFinalIntervals();
      warnOnce("stream input exceeds 16 MiB limit for DST1 selective mode; "
               "failing closed to concrete");
    }
  }
}

void SelectiveInput::ingestByte(size_t offset, uint8_t value) {
  ingestBytes(offset, &value, 1);
}

bool SelectiveInput::isOffsetSymbolic(size_t offset) const {
  if (g_config.selectiveMode == SelectiveMode::All) {
    if (!g_config.hasSymbolicRanges) {
      return true;
    }
    return containsOffset(resolvedIntervals_, offset);
  }

  if (!dst1Resolved_) {
    return false;
  }
  return containsOffset(resolvedIntervals_, offset);
}

void SelectiveInput::recordSymbolicOffset(size_t offset) {
  const size_t end =
      (offset == std::numeric_limits<size_t>::max()) ? offset : offset + 1U;
  addMergedInterval(markedSymbolicIntervals_, offset, end);
  dirty_ = true;
}

void SelectiveInput::recordConstraint(uint64_t solverTimeUs) {
  ++constraintCount_;
  solverTimeUs_ = solverTimeUs;
  dirty_ = true;
  if (!g_config.selectiveStatsFile.empty() &&
      (constraintCount_ <= 16U || (constraintCount_ & 63U) == 0U)) {
    flushStatsIfEnabled(false);
  }
}

void SelectiveInput::recordTestcaseGenerated(uint64_t solverTimeUs) {
  ++testcaseCount_;
  solverTimeUs_ = solverTimeUs;
  dirty_ = true;
  flushStatsIfEnabled(true);
}

void SelectiveInput::flushStatsIfEnabled(bool force) {
  if (g_config.selectiveStatsFile.empty()) {
    return;
  }
  if (!force && !dirty_) {
    return;
  }

  const std::string &path = g_config.selectiveStatsFile;
  const size_t ingestedBytes = sumIntervalLengths(ingestedIntervals_);
  const size_t totalBytes =
      preloaded_ ? std::max(ingestedBytes, preloadedSize_) : ingestedBytes;
  const size_t symbolicBytes = sumIntervalLengths(markedSymbolicIntervals_);

  bool parseOk = true;
  std::string err = parseError_;
  if (g_config.selectiveMode != SelectiveMode::All) {
    parseOk = dst1Resolved_ && !dst1Failed_;
    if (!parseOk && err.empty()) {
      err = dst1Failed_ ? "invalid_dst1_input" : "truncated_dst1_input";
    }
  }

  const std::vector<ByteRange> *reportIntervals = &resolvedIntervals_;
  if (g_config.selectiveMode == SelectiveMode::All &&
      !g_config.hasSymbolicRanges) {
    reportIntervals = &ingestedIntervals_;
  }

  std::ostringstream oss;
  oss << "{\n"
      << "  \"mode\": \"" << selectiveModeName(g_config.selectiveMode)
      << "\",\n"
      << "  \"has_explicit_ranges\": "
      << (g_config.hasSymbolicRanges ? "true" : "false") << ",\n"
      << "  \"parse_ok\": " << (parseOk ? "true" : "false") << ",\n"
      << "  \"parse_error\": \"" << jsonEscape(err) << "\",\n"
      << "  \"total_bytes\": " << totalBytes << ",\n"
      << "  \"symbolic_bytes\": " << symbolicBytes << ",\n"
      << "  \"constraints\": " << constraintCount_ << ",\n"
      << "  \"testcases\": " << testcaseCount_ << ",\n"
      << "  \"solver_time_us\": " << solverTimeUs_ << ",\n"
      << "  \"resolved_intervals\": [";

  for (size_t i = 0; i < reportIntervals->size(); ++i) {
    if (i > 0) {
      oss << ", ";
    }
    oss << "[" << (*reportIntervals)[i].start << ", "
        << (*reportIntervals)[i].end << "]";
  }
  oss << "]\n}\n";

  const std::string payload = oss.str();
  const std::string tmpPath =
      path + ".tmp." + std::to_string(static_cast<unsigned long>(::getpid()));

  const int fd = ::open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) {
    return;
  }
  const bool wrote = writeAllPosix(fd, payload.data(), payload.size());
  const int closeRc = ::close(fd);
  if (!wrote || closeRc != 0) {
    ::unlink(tmpPath.c_str());
    return;
  }
  if (::rename(tmpPath.c_str(), path.c_str()) != 0) {
    ::unlink(tmpPath.c_str());
    return;
  }

  dirty_ = false;
}

void SelectiveInput::warnOnce(const std::string &message) {
  if (warned_) {
    return;
  }
  warned_ = true;
  if (g_config.selectiveDebug || !g_config.selectiveStatsFile.empty() ||
      g_config.selectiveMode != SelectiveMode::All) {
    std::cerr << "SymCC selective warning: " << message << std::endl;
  }
}

void SelectiveInput::addMergedInterval(std::vector<ByteRange> &intervals,
                                       size_t start, size_t end) {
  if (start >= end) {
    return;
  }
  auto it = std::lower_bound(
      intervals.begin(), intervals.end(), start,
      [](const ByteRange &r, size_t val) { return r.end < val; });

  size_t mergedStart = start;
  size_t mergedEnd = end;
  auto eraseBegin = it;
  while (it != intervals.end() && it->start <= mergedEnd) {
    mergedStart = std::min(mergedStart, it->start);
    mergedEnd = std::max(mergedEnd, it->end);
    ++it;
  }

  if (eraseBegin == it) {
    intervals.insert(eraseBegin, ByteRange{mergedStart, mergedEnd});
  } else {
    eraseBegin->start = mergedStart;
    eraseBegin->end = mergedEnd;
    intervals.erase(eraseBegin + 1, it);
  }
}

size_t SelectiveInput::sumIntervalLengths(
    const std::vector<ByteRange> &intervals) const {
  size_t total = 0;
  for (const auto &iv : intervals) {
    if (iv.end > iv.start) {
      total += (iv.end - iv.start);
    }
  }
  return total;
}

bool SelectiveInput::containsOffset(const std::vector<ByteRange> &intervals,
                                    size_t offset) const {
  auto it = std::upper_bound(
      intervals.begin(), intervals.end(), offset,
      [](size_t val, const ByteRange &r) { return val < r.end; });
  return it != intervals.end() && offset >= it->start && offset < it->end;
}
