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

#ifndef SELECTIVE_INPUT_H
#define SELECTIVE_INPUT_H

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "Config.h"

/// Tracks concrete input framing, selective byte-offset masks, and opt-in
/// telemetry under runtimeMutex().
class SelectiveInput {
public:
  /// Initialize selective state and preload regular/configured inputs if needed.
  /// Must be called before acquiring runtimeMutex().
  void initialize();

  /// Preload a configured FileInput path outside inputIoMutex()/runtimeMutex().
  void preloadFileIfUnloaded(const char *path);

  /// Return true if input bytes were preloaded from a regular file.
  bool isPreloaded() const {
    return preloaded_.load(std::memory_order_acquire);
  }

  bool inputRejected() const {
    return dst1Failed_.load(std::memory_order_acquire);
  }

  /// Candidates from selective streams are published only after validation/EOF.
  bool candidatesReady() const;

  /// Seed all preloaded concrete input bytes into the active solver backend
  /// before any symbolic branch can emit a candidate.
  void seedPreloadedBytesToSolver();

  /// Record that raw fd EOF is already known for the upcoming ingest batch
  /// (caller holds runtimeMutex()).
  void markStreamEofHint();

  /// Notify that the symbolic input stream reached EOF (caller holds
  /// runtimeMutex()).
  void notifyStreamEof();

  /// Record ingested input bytes (caller holds runtimeMutex()).
  void ingestBytes(size_t offset, const void *data, size_t length);

  /// Record a single ingested input byte (caller holds runtimeMutex()).
  void ingestByte(size_t offset, uint8_t value);

  /// Return true if input `offset` should receive a symbolic expression
  /// (caller holds runtimeMutex()).
  bool isOffsetSymbolic(size_t offset) const;

  /// Record that `offset` was actually tainted symbolically
  /// (caller holds runtimeMutex()).
  void recordSymbolicOffset(size_t offset);

  /// Record a symbolic path constraint and solver elapsed time
  /// (caller holds runtimeMutex()).
  void recordConstraint(uint64_t solverTimeUs);

  /// Record a newly generated testcase and solver elapsed time
  /// (caller holds runtimeMutex()).
  void recordTestcaseGenerated(uint64_t solverTimeUs);

  /// Record a Layer-2 runtime expression complexity auto-concretization event
  /// (caller holds runtimeMutex()).
  void recordComplexityConcretized();

  /// Update Layer-3 solver defense telemetry snapshot
  /// (caller holds runtimeMutex()).
  void updateSolverDefenseStats(uint64_t skippedIntractableSites,
                                uint64_t skippedHighDepConstraints,
                                uint64_t solverTimeouts,
                                uint64_t cooledDownSites);

  /// Flush selective stats atomically if SYMCC_SELECTIVE_STATS_FILE is set
  /// (caller holds runtimeMutex()).
  void flushStatsIfEnabled(bool force = false);

private:
  enum class Dst1StreamStage {
    Header,
    RespDnsHeader,
    RespQuestions,
    RespRrName,
    RespRrHeader,
    RespFinish,
    PostPayload,
    Complete,
    Failed,
  };

  void preloadPathLockedFree(const std::string &path, int fdOverride);
  void resolveStaticOrPreloaded(std::vector<uint8_t> bytes, bool preloaded,
                                bool tooLarge, bool readError);
  void seedPreloadedBytesToSolverLocked();
  void resetDst1StreamParser();
  void failDst1Stream(const std::string &errorCode);
  void advanceStreamingDst1(bool eofKnown);
  void computeFinalIntervals();
  void warnOnce(const std::string &message);
  void addMergedInterval(std::vector<ByteRange> &intervals, size_t start,
                         size_t end);
  size_t sumIntervalLengths(const std::vector<ByteRange> &intervals) const;
  bool containsOffset(const std::vector<ByteRange> &intervals,
                      size_t offset) const;

  bool initialized_ = false;
  std::atomic<bool> preloaded_{false};
  std::atomic<bool> preloadedAttempted_{false};
  bool seededToSolver_ = false;
  bool dst1Resolved_ = false;
  std::atomic<bool> dst1Failed_{false};
  bool fallbackTriggered_ = false;
  bool streamEofKnown_ = false;
  bool warned_ = false;
  bool dirty_ = false;

  Dst1StreamStage streamStage_ = Dst1StreamStage::Header;
  bool streamHasExpectedTotal_ = false;
  size_t streamExpectedTotal_ = 0;
  std::vector<ByteRange> streamResponseSpans_;
  size_t streamRespIdx_ = 0;
  size_t streamRespPos_ = 0;
  size_t streamRemainingQuestions_ = 0;
  size_t streamRemainingRRs_ = 0;

  std::string parseError_;
  std::vector<uint8_t> buffer_;
  size_t contiguousBufferLen_ = 0;
  size_t preloadedSize_ = 0;

  std::vector<ByteRange> dst1Intervals_;
  std::vector<ByteRange> resolvedIntervals_;
  std::vector<ByteRange> ingestedIntervals_;
  std::vector<ByteRange> markedSymbolicIntervals_;

  uint64_t constraintCount_ = 0;
  uint64_t testcaseCount_ = 0;
  uint64_t solverTimeUs_ = 0;
  uint64_t complexityConcretizedCount_ = 0;
  uint64_t skippedIntractableSitesCount_ = 0;
  uint64_t skippedHighDepConstraintsCount_ = 0;
  uint64_t solverTimeoutsCount_ = 0;
  uint64_t cooledDownSitesCount_ = 0;
};

/// Global singleton selective input coordinator.
SelectiveInput &selectiveInput();

/// Initialize selective input subsystem (called once during _sym_initialize()).
void initSelectiveInput();

#endif
