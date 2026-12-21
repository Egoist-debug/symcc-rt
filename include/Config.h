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

#ifndef CONFIG_H
#define CONFIG_H

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

/// Half-open byte offset interval [start, end).
struct ByteRange {
  size_t start = 0;
  size_t end = 0;
};

/// Selective symbolization modes for structured DST1/DNS inputs.
enum class SelectiveMode {
  All,
  Dst1ResponseRdata,
  Dst1ResponseSections,
  Dst1ResponseFull,
};

/// Marker struct for fully concrete execution.
struct NoInput {};

/// Marker struct for symbolic input from stdin.
struct StdinInput {};

/// Marker struct for symbolic input via _sym_make_symbolic.
struct MemoryInput {};

/// Configuration for symbolic input from a file.
struct FileInput {
  /// The name of input file.
  std::string fileName;
};

struct Config {
  using InputConfig = std::variant<NoInput, StdinInput, MemoryInput, FileInput>;

  /// The configuration for our symbolic input.
  InputConfig input = StdinInput{};

  /// The directory for storing new outputs.
  std::string outputDir = "/tmp/output";

  /// The file to log constraint solving information to.
  std::string logFile = "";

  /// Do we prune expressions on hot paths?
  bool pruning = false;

  /// The random seed to feed the Z3 solver with.
  std::optional<size_t> randomSeed = std::nullopt;

  /// The AFL coverage map to initialize with.
  ///
  /// Specifying a file name here allows us to track already covered program
  /// locations across multiple program executions.
  std::string aflCoverageMap = "";

  /// The garbage collection threshold.
  ///
  /// We will start collecting unused symbolic expressions if the total number
  /// of allocated expressions in the target program exceeds this number.
  ///
  /// Collecting too often hurts performance, whereas delaying garbage
  /// collection for too long might make us run out of memory. The goal of this
  /// empirically determined constant is to keep peek memory consumption below
  /// 2GB on most workloads because requiring that amount of memory per core
  /// participating in the analysis seems reasonable.
  size_t garbageCollectionThreshold = 5'000'000;

  /// Raw SYMCC_SYMBOLIC_RANGES specification (empty when unset).
  std::string symbolicRangesRaw = "";

  /// Whether SYMCC_SYMBOLIC_RANGES was explicitly configured.
  bool hasSymbolicRanges = false;

  /// Normalized sorted, non-overlapping half-open symbolic byte intervals.
  std::vector<ByteRange> symbolicRanges;

  /// Automatic selective symbolization mode (SYMCC_SELECTIVE_MODE).
  SelectiveMode selectiveMode = SelectiveMode::All;

  /// Optional opt-in escalation mode (SYMCC_SELECTIVE_FALLBACK_MODE),
  /// e.g. dst1_response_full when dst1_response_sections encounters a
  /// malformed DNS response question or zero post-question bytes on an
  /// otherwise wire-valid DST1 transcript. Unset preserves strict fail-closed.
  std::optional<SelectiveMode> selectiveFallbackMode = std::nullopt;

  /// Optional 0-based response index filter (SYMCC_SELECTIVE_RESPONSE_INDEX).
  std::vector<size_t> selectiveResponseIndices;

  /// Optional JSON stats output path (SYMCC_SELECTIVE_STATS_FILE).
  std::string selectiveStatsFile = "";

  /// Opt-in debug diagnostics (SYMCC_SELECTIVE_DEBUG).
  bool selectiveDebug = false;

  /// Optional per-query Z3 solver timeout in milliseconds (SYMCC_SOLVER_TIMEOUT_MS).
  std::optional<unsigned> solverTimeoutMs = std::nullopt;

  /// Optional process-level cumulative Z3 solver budget in milliseconds
  /// (SYMCC_MAX_TOTAL_SOLVER_TIME_MS). Unset means unlimited.
  std::optional<uint64_t> maxTotalSolverTimeMs = std::nullopt;

  /// Whether QSYM context-sensitive branch pruning re-solves covered edges in
  /// new call/branch contexts (SYMCC_QSYM_CONTEXT_SENSITIVE; default true).
  bool qsymContextSensitive = true;

  /// Optional Layer-2 runtime non-linear expression complexity bounds
  /// (SYMCC_MAX_EXPR_MIX_SCORE, SYMCC_MAX_EXPR_DEPTH). Unset means unlimited.
  std::optional<uint32_t> maxExprMixScore = std::nullopt;
  std::optional<uint32_t> maxExprDepth = std::nullopt;

  /// Optional Layer-3 adaptive per-site solver timeout circuit breaker
  /// (SYMCC_SITE_TIMEOUT_LIMIT) and constraint input-byte dependency fan-in
  /// guard (SYMCC_MAX_CONSTRAINT_DEPS). Unset means disabled.
  std::optional<uint32_t> siteTimeoutLimit = std::nullopt;
  std::optional<uint32_t> maxConstraintDeps = std::nullopt;
};

/// The global configuration object.
///
/// It should be initialized once before we start executing the program and
/// never changed afterwards.
extern Config g_config;

/// Populate g_config from the environment.
///
/// The function will throw std::runtime_error if the value of an environment
/// variable used for configuration cannot be interpreted.
void loadConfig();

#endif
