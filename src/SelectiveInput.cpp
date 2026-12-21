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
#include <unistd.h>
#include <variant>

#include "Runtime.h"
#include "Shadow.h"
#include "LibcWrappers.h"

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

enum class NameSkipStatus {
  Ok,
  NeedMore,
  Invalid,
};

NameSkipStatus trySkipDnsNamePrefix(const uint8_t *pkt, size_t availLen,
                                    size_t pktLen, size_t *posIo) {
  size_t pos = *posIo;
  size_t steps = 0;
  while (pos < pktLen && steps < pktLen) {
    if (pos >= availLen) {
      return NameSkipStatus::NeedMore;
    }
    const uint8_t label = pkt[pos];
    if (label == 0) {
      *posIo = pos + 1U;
      return NameSkipStatus::Ok;
    }
    const uint8_t tag = label & 0xC0U;
    if (tag == 0xC0U) {
      if (pos + 2U > pktLen) {
        return NameSkipStatus::Invalid;
      }
      if (pos + 2U > availLen) {
        return NameSkipStatus::NeedMore;
      }
      *posIo = pos + 2U;
      return NameSkipStatus::Ok;
    }
    if (tag != 0) {
      return NameSkipStatus::Invalid;
    }
    const size_t labelLen = static_cast<size_t>(label);
    if (labelLen > 63U || pos + 1U + labelLen > pktLen) {
      return NameSkipStatus::Invalid;
    }
    if (pos + 1U + labelLen > availLen) {
      return NameSkipStatus::NeedMore;
    }
    pos += 1U + labelLen;
    ++steps;
  }
  return NameSkipStatus::Invalid;
}

bool indexSelected(const std::vector<size_t> &filter, size_t idx) {
  if (filter.empty()) {
    return true;
  }
  return std::binary_search(filter.begin(), filter.end(), idx);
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
  finishClosedStdinInput();
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  _sym_publish_pending_candidates();
  if (!g_config.selectiveStatsFile.empty()) {
    selectiveInput().flushStatsIfEnabled(true);
  }
}

void SelectiveInput::initialize() {
  if (initialized_) {
    return;
  }
  initialized_ = true;

  std::atexit(_sym_flush_selective_stats);
  if (!g_config.selectiveStatsFile.empty()) {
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
      if (::fstat(STDIN_FILENO, &st) == 0 && S_ISREG(st.st_mode)) {
        preloadPathLockedFree("", STDIN_FILENO);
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
    if (preloadedAttempted_.load(std::memory_order_acquire) || dst1Resolved_ ||
        dst1Failed_) {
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
  if (!preloaded_.load(std::memory_order_acquire) || seededToSolver_ ||
      buffer_.empty()) {
    return;
  }
  for (size_t i = 0; i < buffer_.size(); ++i) {
    _sym_record_input_byte(i, buffer_[i]);
  }
  seededToSolver_ = true;
}

void SelectiveInput::markStreamEofHint() { streamEofKnown_ = true; }

bool SelectiveInput::candidatesReady() const {
  if (inputRejected()) {
    return false;
  }
  if (g_config.selectiveMode != SelectiveMode::All) {
    return dst1Resolved_ && (isPreloaded() || streamEofKnown_);
  }
  return !g_config.hasSymbolicRanges || isPreloaded() || streamEofKnown_ ||
         std::holds_alternative<MemoryInput>(g_config.input);
}

void SelectiveInput::notifyStreamEof() {
  streamEofKnown_ = true;
  if (g_config.selectiveMode != SelectiveMode::All &&
      !preloaded_.load(std::memory_order_acquire)) {
    advanceStreamingDst1(true);
    flushStatsIfEnabled(false);
  }
  _sym_publish_pending_candidates();
}

void SelectiveInput::preloadPathLockedFree(const std::string &path,
                                           int fdOverride) {
  int fd = fdOverride;
  bool shouldClose = false;
  if (fd < 0) {
    fd = ::open(path.c_str(), O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
      return;
    }
    shouldClose = true;
  }

  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    if (shouldClose) {
      ::close(fd);
    }
    return;
  }

  off_t baseOffset = 0;
  if (fdOverride >= 0) {
    const off_t cur = ::lseek(fd, 0, SEEK_CUR);
    if (cur > 0) {
      baseOffset = cur;
    }
  }

  if (st.st_size < baseOffset ||
      static_cast<size_t>(st.st_size - baseOffset) > kMaxPreloadBytes) {
    if (shouldClose) {
      ::close(fd);
    }
    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
    preloadedAttempted_.store(true, std::memory_order_release);
    resolveStaticOrPreloaded({}, true, true, false);
    return;
  }

  const size_t targetSize = static_cast<size_t>(st.st_size - baseOffset);
  std::vector<uint8_t> data(targetSize);
  size_t totalRead = 0;
  bool ioErr = false;

  while (totalRead < targetSize) {
    const ssize_t n =
        (fdOverride >= 0)
            ? ::pread(fd, data.data() + totalRead, targetSize - totalRead,
                      baseOffset + static_cast<off_t>(totalRead))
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
  preloadedAttempted_.store(true, std::memory_order_release);
  resolveStaticOrPreloaded(std::move(data), true, false, ioErr);
}

void SelectiveInput::resetDst1StreamParser() {
  streamStage_ = Dst1StreamStage::Header;
  streamHasExpectedTotal_ = false;
  streamExpectedTotal_ = 0;
  streamResponseSpans_.clear();
  streamRespIdx_ = 0;
  streamRespPos_ = 0;
  streamRemainingQuestions_ = 0;
  streamRemainingRRs_ = 0;
  dst1Intervals_.clear();
  dst1Resolved_ = false;
  dst1Failed_ = false;
  fallbackTriggered_ = false;
  parseError_.clear();
}

void SelectiveInput::failDst1Stream(const std::string &errorCode) {
  streamStage_ = Dst1StreamStage::Failed;
  dst1Failed_ = true;
  dst1Resolved_ = false;
  dst1Intervals_.clear();
  resolvedIntervals_.clear();
  // This runtime has a single configured symbolic input; its derived shadow
  // becomes invalid with it, including copies outside the original read buffer.
  for (const auto &page : g_shadow_pages) {
    std::fill_n(page.second, kPageSize, nullptr);
  }
  g_has_symbolic_shadow.store(false, std::memory_order_release);
  markedSymbolicIntervals_.clear();
  constraintCount_ = 0;
  _sym_publish_pending_candidates();
  parseError_ = errorCode.empty() ? "invalid_dst1_input" : errorCode;
  dirty_ = true;
  warnOnce("invalid/truncated DST1 input (" + parseError_ +
           "); failing closed to concrete");
}

void SelectiveInput::resolveStaticOrPreloaded(std::vector<uint8_t> bytes,
                                              bool preloaded, bool tooLarge,
                                              bool readError) {
  preloaded_.store(preloaded, std::memory_order_release);
  preloadedSize_ = bytes.size();
  dirty_ = true;

  if (tooLarge) {
    if (g_config.selectiveMode != SelectiveMode::All) {
      failDst1Stream("input_exceeds_16mib_preload_limit");
    }
    return;
  }
  if (readError) {
    if (g_config.selectiveMode != SelectiveMode::All) {
      failDst1Stream("preload_read_error");
    }
    return;
  }

  buffer_ = std::move(bytes);
  contiguousBufferLen_ = buffer_.size();

  if (g_config.selectiveMode == SelectiveMode::All) {
    return;
  }

  resetDst1StreamParser();
  streamEofKnown_ = true;
  advanceStreamingDst1(true);
}

void SelectiveInput::advanceStreamingDst1(bool eofKnown) {
  if (g_config.selectiveMode == SelectiveMode::All ||
      streamStage_ == Dst1StreamStage::Failed) {
    return;
  }

  const uint8_t *buf = buffer_.data();
  const size_t len = contiguousBufferLen_;

  if (streamHasExpectedTotal_ && len > streamExpectedTotal_) {
    failDst1Stream("dst1_length_mismatch");
    return;
  }
  if (streamStage_ == Dst1StreamStage::Complete) {
    return;
  }

  static constexpr char kMagic[4] = {'D', 'S', 'T', '1'};

  while (streamStage_ != Dst1StreamStage::Complete &&
         streamStage_ != Dst1StreamStage::Failed) {
    switch (streamStage_) {
    case Dst1StreamStage::Header: {
      const size_t magicCheck = std::min<size_t>(len, 4U);
      if (magicCheck > 0U && std::memcmp(buf, kMagic, magicCheck) != 0) {
        failDst1Stream("invalid_dst1_magic");
        return;
      }
      if (len < 4U) {
        if (eofKnown) {
          failDst1Stream("input_shorter_than_dst1_magic");
        }
        return;
      }

      if (len >= 5U) {
        const size_t respCount = static_cast<size_t>(buf[4]);
        if (respCount == 0U || respCount > kMaxDst1Responses) {
          failDst1Stream("invalid_dst1_response_count");
          return;
        }
      }
      if (len >= 6U && buf[5] != 0U) {
        failDst1Stream("invalid_dst1_reserved_byte");
        return;
      }
      if (len >= 8U && readU16LE(buf + 6) == 0U) {
        failDst1Stream("empty_dst1_client_query");
        return;
      }
      if (len < 10U) {
        if (eofKnown) {
          failDst1Stream("truncated_dst1_header");
        }
        return;
      }

      const size_t respCount = static_cast<size_t>(buf[4]);
      const size_t headerLen = 10U + 2U * respCount;
      if (len < headerLen) {
        if (eofKnown) {
          failDst1Stream("truncated_dst1_length_table");
        }
        return;
      }

      const size_t clientQueryLen = static_cast<size_t>(readU16LE(buf + 6));
      const size_t postCheckQueryLen = static_cast<size_t>(readU16LE(buf + 8));
      if (clientQueryLen == 0U) {
        failDst1Stream("empty_dst1_client_query");
        return;
      }

      size_t expectedTotal = headerLen;
      if (expectedTotal > kMaxPreloadBytes ||
          clientQueryLen > kMaxPreloadBytes - expectedTotal) {
        failDst1Stream("dst1_length_overflow");
        return;
      }
      expectedTotal += clientQueryLen;

      streamResponseSpans_.clear();
      streamResponseSpans_.reserve(respCount);
      for (size_t i = 0; i < respCount; ++i) {
        const size_t rlen = static_cast<size_t>(readU16LE(buf + 10U + 2U * i));
        if (rlen == 0U) {
          failDst1Stream("empty_dst1_response");
          return;
        }
        if (rlen < 12U) {
          failDst1Stream("response_shorter_than_dns_header");
          return;
        }
        if (rlen > kMaxPreloadBytes - expectedTotal) {
          failDst1Stream("dst1_response_length_overflow");
          return;
        }
        streamResponseSpans_.push_back(
            ByteRange{expectedTotal, expectedTotal + rlen});
        expectedTotal += rlen;
      }

      if (postCheckQueryLen > kMaxPreloadBytes - expectedTotal) {
        failDst1Stream("dst1_post_check_length_overflow");
        return;
      }
      expectedTotal += postCheckQueryLen;

      streamHasExpectedTotal_ = true;
      streamExpectedTotal_ = expectedTotal;
      if (len > streamExpectedTotal_) {
        failDst1Stream("dst1_length_mismatch");
        return;
      }
      if (eofKnown && len < streamExpectedTotal_) {
        failDst1Stream("truncated_dst1_payload");
        return;
      }

      streamRespIdx_ = 0U;
      streamStage_ = Dst1StreamStage::RespDnsHeader;
      break;
    }

    case Dst1StreamStage::RespDnsHeader: {
      if (streamRespIdx_ >= streamResponseSpans_.size()) {
        streamStage_ = Dst1StreamStage::PostPayload;
        break;
      }

      const size_t respStart = streamResponseSpans_[streamRespIdx_].start;
      const size_t respEnd = streamResponseSpans_[streamRespIdx_].end;
      const size_t respLen = respEnd - respStart;
      const bool selected =
          indexSelected(g_config.selectiveResponseIndices, streamRespIdx_);

      if (g_config.selectiveMode == SelectiveMode::Dst1ResponseFull) {
        if (selected) {
          addMergedInterval(dst1Intervals_, respStart, respEnd);
          computeFinalIntervals();
          dirty_ = true;
        }
        ++streamRespIdx_;
        break;
      }

      if (len < respStart + 12U) {
        if (eofKnown) {
          failDst1Stream("truncated_dst1_payload");
        }
        return;
      }

      const uint8_t *resp = buf + respStart;
      const uint16_t qdcount = readU16BE(resp + 4);
      const uint16_t ancount = readU16BE(resp + 6);
      const uint16_t nscount = readU16BE(resp + 8);
      const uint16_t arcount = readU16BE(resp + 10);

      streamRespPos_ = 12U;
      streamRemainingQuestions_ = static_cast<size_t>(qdcount);
      streamRemainingRRs_ = static_cast<size_t>(ancount) +
                            static_cast<size_t>(nscount) +
                            static_cast<size_t>(arcount);
      if (g_config.selectiveMode == SelectiveMode::Dst1ResponseRdata &&
          streamRemainingRRs_ > respLen) {
        failDst1Stream("excessive_dns_rr_count");
        return;
      }
      streamStage_ = Dst1StreamStage::RespQuestions;
      break;
    }

    case Dst1StreamStage::RespQuestions: {
      const size_t respStart = streamResponseSpans_[streamRespIdx_].start;
      const size_t respEnd = streamResponseSpans_[streamRespIdx_].end;
      const size_t respLen = respEnd - respStart;
      const size_t availLen =
          (len > respStart) ? (std::min(len, respEnd) - respStart) : 0U;

      if (streamRemainingQuestions_ == 0U) {
        if (g_config.selectiveMode == SelectiveMode::Dst1ResponseSections) {
          const bool selected =
              indexSelected(g_config.selectiveResponseIndices, streamRespIdx_);
          if (selected) {
            if (streamRespPos_ < respLen) {
              addMergedInterval(dst1Intervals_, respStart + streamRespPos_,
                                respEnd);
              computeFinalIntervals();
              dirty_ = true;
            } else if (g_config.selectiveFallbackMode ==
                       SelectiveMode::Dst1ResponseFull) {
              addMergedInterval(dst1Intervals_, respStart, respEnd);
              fallbackTriggered_ = true;
              computeFinalIntervals();
              dirty_ = true;
            }
          }
          ++streamRespIdx_;
          streamStage_ = Dst1StreamStage::RespDnsHeader;
        } else {
          streamStage_ = Dst1StreamStage::RespRrName;
        }
        break;
      }

      const uint8_t *resp = buf + respStart;
      size_t qpos = streamRespPos_;
      const NameSkipStatus ns =
          trySkipDnsNamePrefix(resp, availLen, respLen, &qpos);
      if (ns == NameSkipStatus::Invalid) {
        if (g_config.selectiveMode == SelectiveMode::Dst1ResponseSections &&
            g_config.selectiveFallbackMode == SelectiveMode::Dst1ResponseFull) {
          const bool selected =
              indexSelected(g_config.selectiveResponseIndices, streamRespIdx_);
          if (selected) {
            addMergedInterval(dst1Intervals_, respStart, respEnd);
            fallbackTriggered_ = true;
            computeFinalIntervals();
            dirty_ = true;
          }
          ++streamRespIdx_;
          streamStage_ = Dst1StreamStage::RespDnsHeader;
          break;
        }
        failDst1Stream("malformed_dns_question");
        return;
      }
      if (ns == NameSkipStatus::NeedMore) {
        if (eofKnown) {
          failDst1Stream("truncated_dst1_payload");
        }
        return;
      }
      if (qpos + 4U > respLen) {
        if (g_config.selectiveMode == SelectiveMode::Dst1ResponseSections &&
            g_config.selectiveFallbackMode == SelectiveMode::Dst1ResponseFull) {
          const bool selected =
              indexSelected(g_config.selectiveResponseIndices, streamRespIdx_);
          if (selected) {
            addMergedInterval(dst1Intervals_, respStart, respEnd);
            fallbackTriggered_ = true;
            computeFinalIntervals();
            dirty_ = true;
          }
          ++streamRespIdx_;
          streamStage_ = Dst1StreamStage::RespDnsHeader;
          break;
        }
        failDst1Stream("malformed_dns_question");
        return;
      }
      if (qpos + 4U > availLen) {
        if (eofKnown) {
          failDst1Stream("truncated_dst1_payload");
        }
        return;
      }
      streamRespPos_ = qpos + 4U;
      --streamRemainingQuestions_;
      break;
    }

    case Dst1StreamStage::RespRrName: {
      if (streamRemainingRRs_ == 0U) {
        streamStage_ = Dst1StreamStage::RespFinish;
        break;
      }

      const size_t respStart = streamResponseSpans_[streamRespIdx_].start;
      const size_t respEnd = streamResponseSpans_[streamRespIdx_].end;
      const size_t respLen = respEnd - respStart;
      const size_t availLen =
          (len > respStart) ? (std::min(len, respEnd) - respStart) : 0U;
      const uint8_t *resp = buf + respStart;

      size_t rpos = streamRespPos_;
      const NameSkipStatus ns =
          trySkipDnsNamePrefix(resp, availLen, respLen, &rpos);
      if (ns == NameSkipStatus::Invalid) {
        failDst1Stream("malformed_dns_rr_header");
        return;
      }
      if (ns == NameSkipStatus::NeedMore) {
        if (eofKnown) {
          failDst1Stream("truncated_dst1_payload");
        }
        return;
      }
      streamRespPos_ = rpos;
      streamStage_ = Dst1StreamStage::RespRrHeader;
      break;
    }

    case Dst1StreamStage::RespRrHeader: {
      const size_t respStart = streamResponseSpans_[streamRespIdx_].start;
      const size_t respEnd = streamResponseSpans_[streamRespIdx_].end;
      const size_t respLen = respEnd - respStart;
      const size_t availLen =
          (len > respStart) ? (std::min(len, respEnd) - respStart) : 0U;

      if (streamRespPos_ + 10U > respLen) {
        failDst1Stream("malformed_dns_rr_header");
        return;
      }
      if (streamRespPos_ + 10U > availLen) {
        if (eofKnown) {
          failDst1Stream("truncated_dst1_payload");
        }
        return;
      }

      const uint8_t *resp = buf + respStart;
      const size_t rdlength =
          static_cast<size_t>(readU16BE(resp + streamRespPos_ + 8U));
      const size_t rdataStart = streamRespPos_ + 10U;
      if (rdlength > respLen - rdataStart) {
        failDst1Stream("truncated_dns_rdata");
        return;
      }
      if (streamRemainingRRs_ == 1U && rdataStart + rdlength != respLen) {
        failDst1Stream("trailing_bytes_after_dns_rrs");
        return;
      }

      const bool selected =
          indexSelected(g_config.selectiveResponseIndices, streamRespIdx_);
      if (selected && rdlength > 0U) {
        addMergedInterval(dst1Intervals_, respStart + rdataStart,
                          respStart + rdataStart + rdlength);
        computeFinalIntervals();
        dirty_ = true;
      }
      streamRespPos_ = rdataStart + rdlength;
      --streamRemainingRRs_;
      streamStage_ = Dst1StreamStage::RespRrName;
      break;
    }

    case Dst1StreamStage::RespFinish: {
      const size_t respStart = streamResponseSpans_[streamRespIdx_].start;
      const size_t respEnd = streamResponseSpans_[streamRespIdx_].end;
      const size_t respLen = respEnd - respStart;
      if (streamRespPos_ != respLen) {
        failDst1Stream("trailing_bytes_after_dns_rrs");
        return;
      }
      ++streamRespIdx_;
      streamStage_ = Dst1StreamStage::RespDnsHeader;
      break;
    }

    case Dst1StreamStage::PostPayload: {
      if (len < streamExpectedTotal_) {
        if (eofKnown) {
          failDst1Stream("truncated_dst1_payload");
        }
        return;
      }
      if (len > streamExpectedTotal_) {
        failDst1Stream("dst1_length_mismatch");
        return;
      }

      if (dst1Intervals_.empty() &&
          g_config.selectiveMode == SelectiveMode::Dst1ResponseSections &&
          g_config.selectiveFallbackMode == SelectiveMode::Dst1ResponseFull) {
        for (size_t i = 0; i < streamResponseSpans_.size(); ++i) {
          if (indexSelected(g_config.selectiveResponseIndices, i)) {
            addMergedInterval(dst1Intervals_, streamResponseSpans_[i].start,
                              streamResponseSpans_[i].end);
            fallbackTriggered_ = true;
          }
        }
      }

      dst1Resolved_ = true;
      dst1Failed_ = false;
      parseError_.clear();
      streamStage_ = Dst1StreamStage::Complete;
      computeFinalIntervals();
      dirty_ = true;
      if (g_config.selectiveDebug) {
        std::cerr << "[selective-debug] DST1 resolved mode="
                  << selectiveModeName(g_config.selectiveMode)
                  << " size=" << len
                  << " dst1_intervals=" << dst1Intervals_.size() << std::endl;
      }
      break;
    }

    case Dst1StreamStage::Complete:
    case Dst1StreamStage::Failed:
    default:
      return;
    }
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

  if (dst1Failed_ || dst1Intervals_.empty()) {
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

  if (g_config.selectiveMode != SelectiveMode::All &&
      !preloaded_.load(std::memory_order_acquire) &&
      streamStage_ != Dst1StreamStage::Failed) {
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
        advanceStreamingDst1(streamEofKnown_);
      }
    } else {
      failDst1Stream("input_exceeds_16mib_stream_limit");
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

  if (dst1Failed_) {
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

void SelectiveInput::recordComplexityConcretized() {
  ++complexityConcretizedCount_;
  dirty_ = true;
}

void SelectiveInput::updateSolverDefenseStats(uint64_t skippedIntractableSites,
                                              uint64_t skippedHighDepConstraints,
                                              uint64_t solverTimeouts,
                                              uint64_t cooledDownSites) {
  if (skippedIntractableSites != skippedIntractableSitesCount_ ||
      skippedHighDepConstraints != skippedHighDepConstraintsCount_ ||
      solverTimeouts != solverTimeoutsCount_ ||
      cooledDownSites != cooledDownSitesCount_) {
    skippedIntractableSitesCount_ = skippedIntractableSites;
    skippedHighDepConstraintsCount_ = skippedHighDepConstraints;
    solverTimeoutsCount_ = solverTimeouts;
    cooledDownSitesCount_ = cooledDownSites;
    dirty_ = true;
  }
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
      preloaded_.load(std::memory_order_acquire)
          ? std::max(ingestedBytes, preloadedSize_)
          : ingestedBytes;
  const size_t symbolicBytes = sumIntervalLengths(markedSymbolicIntervals_);

  bool parseOk = true;
  std::string err = parseError_;
  if (g_config.selectiveMode != SelectiveMode::All) {
    parseOk = dst1Resolved_ && !dst1Failed_;
    if (!parseOk && err.empty()) {
      err = dst1Failed_ ? "invalid_dst1_input" : "truncated_dst1_input";
    }
  }

  const size_t maxIngestedEnd =
      ingestedIntervals_.empty() ? 0U : ingestedIntervals_.back().end;
  const size_t openTailLimit = std::max(totalBytes, maxIngestedEnd);

  const std::vector<ByteRange> *rawReportIntervals = &resolvedIntervals_;
  if (g_config.selectiveMode == SelectiveMode::All &&
      !g_config.hasSymbolicRanges) {
    rawReportIntervals = &ingestedIntervals_;
  }

  std::vector<ByteRange> reportIntervals;
  reportIntervals.reserve(rawReportIntervals->size());
  for (const auto &iv : *rawReportIntervals) {
    size_t end = iv.end;
    if (end == std::numeric_limits<size_t>::max()) {
      end = openTailLimit;
    }
    if (iv.start < end) {
      reportIntervals.push_back(ByteRange{iv.start, end});
    }
  }

  std::ostringstream oss;
  oss << "{\n"
      << "  \"mode\": \"" << selectiveModeName(g_config.selectiveMode)
      << "\",\n"
      << "  \"has_explicit_ranges\": "
      << (g_config.hasSymbolicRanges ? "true" : "false") << ",\n"
      << "  \"parse_ok\": " << (parseOk ? "true" : "false") << ",\n"
      << "  \"fallback_triggered\": " << (fallbackTriggered_ ? "true" : "false")
      << ",\n"
      << "  \"parse_error\": \"" << jsonEscape(err) << "\",\n"
      << "  \"total_bytes\": " << totalBytes << ",\n"
      << "  \"symbolic_bytes\": " << symbolicBytes << ",\n"
      << "  \"constraints\": " << constraintCount_ << ",\n"
      << "  \"testcases\": " << testcaseCount_ << ",\n"
      << "  \"solver_time_us\": " << solverTimeUs_ << ",\n"
      << "  \"complexity_concretized\": " << complexityConcretizedCount_
      << ",\n"
      << "  \"skipped_intractable_sites\": " << skippedIntractableSitesCount_
      << ",\n"
      << "  \"skipped_high_dep_constraints\": "
      << skippedHighDepConstraintsCount_ << ",\n"
      << "  \"solver_timeouts\": " << solverTimeoutsCount_ << ",\n"
      << "  \"cooled_down_sites\": " << cooledDownSitesCount_ << ",\n"
      << "  \"resolved_intervals\": [";

  for (size_t i = 0; i < reportIntervals.size(); ++i) {
    if (i > 0) {
      oss << ", ";
    }
    oss << "[" << reportIntervals[i].start << ", " << reportIntervals[i].end
        << "]";
  }
  oss << "]\n}\n";

  const std::string payload = oss.str();
  const std::string tmpPath =
      path + ".tmp." + std::to_string(static_cast<unsigned long>(::getpid()));

  const int savedErrno = errno;
  const int fd = ::open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) {
    errno = savedErrno;
    return;
  }
  const bool wrote = writeAllPosix(fd, payload.data(), payload.size());
  const int closeRc = ::close(fd);
  if (!wrote || closeRc != 0) {
    ::unlink(tmpPath.c_str());
    errno = savedErrno;
    return;
  }
  if (::rename(tmpPath.c_str(), path.c_str()) != 0) {
    ::unlink(tmpPath.c_str());
    errno = savedErrno;
    return;
  }

  dirty_ = false;
  errno = savedErrno;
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
      const size_t len = iv.end - iv.start;
      if (len > std::numeric_limits<size_t>::max() - total) {
        return std::numeric_limits<size_t>::max();
      }
      total += len;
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
