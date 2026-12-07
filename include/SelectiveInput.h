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

  /// Seed all preloaded concrete input bytes into the active solver backend
  /// before any symbolic branch can emit a candidate.
  void seedPreloadedBytesToSolver();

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

  /// Flush selective stats atomically if SYMCC_SELECTIVE_STATS_FILE is set
  /// (caller holds runtimeMutex()).
  void flushStatsIfEnabled(bool force = false);

private:
  void preloadPathLockedFree(const std::string &path, int fdOverride);
  void spoolAndPreloadPipeStdinLockedFree();
  void resolveStaticOrPreloaded(std::vector<uint8_t> bytes, bool preloaded,
                                bool tooLarge, bool readError);
  void seedPreloadedBytesToSolverLocked();
  void tryResolveBufferedDst1();
  void computeFinalIntervals();
  void warnOnce(const std::string &message);
  void addMergedInterval(std::vector<ByteRange> &intervals, size_t start,
                         size_t end);
  size_t sumIntervalLengths(const std::vector<ByteRange> &intervals) const;
  bool containsOffset(const std::vector<ByteRange> &intervals,
                      size_t offset) const;

  bool initialized_ = false;
  bool preloaded_ = false;
  bool preloadedAttempted_ = false;
  bool seededToSolver_ = false;
  bool dst1Resolved_ = false;
  bool dst1Failed_ = false;
  bool warned_ = false;
  bool dirty_ = false;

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
};

/// Global singleton selective input coordinator.
SelectiveInput &selectiveInput();

/// Initialize selective input subsystem (called once during _sym_initialize()).
void initSelectiveInput();

#endif
