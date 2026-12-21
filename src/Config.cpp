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

#include "Config.h"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <variant>
#include <vector>

namespace {

[[noreturn]] void failConfig(const std::string &message) {
  std::cerr << "SymCC config error: " << message << std::endl;
  throw std::runtime_error(message);
}

bool checkFlagString(std::string value) {
  std::transform(value.begin(), value.end(), value.begin(),
                 [](unsigned char c) { return std::tolower(c); });
  if (value == "1" || value == "on" || value == "yes" || value == "true")
    return true;

  if (value.empty() || value == "0" || value == "off" || value == "no" ||
      value == "false")
    return false;

  std::stringstream msg;
  msg << "Unknown flag value " << value;
  throw std::runtime_error(msg.str());
}

std::string trimAsciiWhitespace(const std::string &text) {
  const auto first = text.find_first_not_of(" \t\r\n");
  if (first == std::string::npos)
    return "";
  const auto last = text.find_last_not_of(" \t\r\n");
  return text.substr(first, last - first + 1);
}

std::vector<std::string> splitStrictCsv(const std::string &raw,
                                        const char *varName) {
  if (raw.empty())
    failConfig(std::string(varName) + " must not be empty");

  std::vector<std::string> tokens;
  size_t pos = 0;
  while (true) {
    const size_t comma = raw.find(',', pos);
    const std::string piece =
        (comma == std::string::npos) ? raw.substr(pos) : raw.substr(pos, comma - pos);
    std::string trimmed = trimAsciiWhitespace(piece);
    if (trimmed.empty())
      failConfig(std::string("Empty token in ") + varName);
    tokens.push_back(std::move(trimmed));
    if (comma == std::string::npos)
      break;
    pos = comma + 1;
  }
  return tokens;
}

size_t parseStrictSizeT(const std::string &token, const char *varName) {
  if (token.empty())
    failConfig(std::string("Empty numeric value in ") + varName);

  for (unsigned char ch : token) {
    if (ch < '0' || ch > '9')
      failConfig(std::string("Non-numeric value '") + token + "' in " + varName);
  }

  try {
    size_t idx = 0;
    const unsigned long long val = std::stoull(token, &idx, 10);
    if (idx != token.size() || val > std::numeric_limits<size_t>::max())
      failConfig(std::string("Numeric overflow '") + token + "' in " + varName);
    return static_cast<size_t>(val);
  } catch (const std::exception &) {
    failConfig(std::string("Invalid numeric value '") + token + "' in " +
               varName);
  }
}

std::vector<ByteRange> parseSymbolicRanges(const std::string &raw) {
  const auto tokens = splitStrictCsv(raw, "SYMCC_SYMBOLIC_RANGES");
  std::vector<ByteRange> ranges;
  ranges.reserve(tokens.size());

  for (const auto &tok : tokens) {
    const size_t colonPos = tok.find(':');
    const size_t dashPos = tok.find('-');
    if (colonPos != std::string::npos && dashPos != std::string::npos) {
      failConfig("Mixed range separators in SYMCC_SYMBOLIC_RANGES token '" +
                 tok + "'");
    }

    if (colonPos != std::string::npos) {
      if (tok.find(':', colonPos + 1) != std::string::npos)
        failConfig("Multiple ':' in SYMCC_SYMBOLIC_RANGES token '" + tok + "'");
      const size_t start =
          parseStrictSizeT(tok.substr(0, colonPos), "SYMCC_SYMBOLIC_RANGES");
      const std::string endStr = tok.substr(colonPos + 1);
      if (endStr.empty()) {
        if (start == std::numeric_limits<size_t>::max()) {
          failConfig("Start offset overflow in open-ended interval '" + tok +
                     "' in SYMCC_SYMBOLIC_RANGES");
        }
        ranges.push_back(
            ByteRange{start, std::numeric_limits<size_t>::max()});
      } else {
        const size_t end = parseStrictSizeT(endStr, "SYMCC_SYMBOLIC_RANGES");
        if (start >= end) {
          failConfig("Invalid half-open interval '" + tok +
                     "' in SYMCC_SYMBOLIC_RANGES (require start < end)");
        }
        ranges.push_back(ByteRange{start, end});
      }
    } else if (dashPos != std::string::npos) {
      if (tok.find('-', dashPos + 1) != std::string::npos)
        failConfig("Multiple '-' in SYMCC_SYMBOLIC_RANGES token '" + tok + "'");
      const size_t start =
          parseStrictSizeT(tok.substr(0, dashPos), "SYMCC_SYMBOLIC_RANGES");
      const size_t endIncl =
          parseStrictSizeT(tok.substr(dashPos + 1), "SYMCC_SYMBOLIC_RANGES");
      if (start > endIncl) {
        failConfig("Inverted inclusive interval '" + tok +
                   "' in SYMCC_SYMBOLIC_RANGES");
      }
      if (endIncl == std::numeric_limits<size_t>::max()) {
        failConfig("Upper bound overflow in SYMCC_SYMBOLIC_RANGES token '" +
                   tok + "'");
      }
      ranges.push_back(ByteRange{start, endIncl + 1});
    } else {
      const size_t off = parseStrictSizeT(tok, "SYMCC_SYMBOLIC_RANGES");
      if (off == std::numeric_limits<size_t>::max()) {
        failConfig("Offset overflow in SYMCC_SYMBOLIC_RANGES token '" + tok +
                   "'");
      }
      ranges.push_back(ByteRange{off, off + 1});
    }
  }

  std::sort(ranges.begin(), ranges.end(),
            [](const ByteRange &a, const ByteRange &b) {
              if (a.start != b.start)
                return a.start < b.start;
              return a.end < b.end;
            });

  std::vector<ByteRange> merged;
  for (const auto &r : ranges) {
    if (merged.empty() || r.start > merged.back().end) {
      merged.push_back(r);
    } else if (r.end > merged.back().end) {
      merged.back().end = r.end;
    }
  }
  return merged;
}

SelectiveMode parseSelectiveMode(const std::string &raw) {
  if (raw == "all")
    return SelectiveMode::All;
  if (raw == "dst1_response_rdata")
    return SelectiveMode::Dst1ResponseRdata;
  if (raw == "dst1_response_sections")
    return SelectiveMode::Dst1ResponseSections;
  if (raw == "dst1_response_full")
    return SelectiveMode::Dst1ResponseFull;
  failConfig("Unknown SYMCC_SELECTIVE_MODE '" + raw + "'");
}

std::vector<size_t> parseResponseIndices(const std::string &raw) {
  const auto tokens = splitStrictCsv(raw, "SYMCC_SELECTIVE_RESPONSE_INDEX");
  std::vector<size_t> indices;
  indices.reserve(tokens.size());
  for (const auto &tok : tokens) {
    const size_t idx = parseStrictSizeT(tok, "SYMCC_SELECTIVE_RESPONSE_INDEX");
    if (idx >= 16) {
      failConfig("SYMCC_SELECTIVE_RESPONSE_INDEX out of range (must be < 16): " +
                 tok);
    }
    indices.push_back(idx);
  }
  std::sort(indices.begin(), indices.end());
  indices.erase(std::unique(indices.begin(), indices.end()), indices.end());
  return indices;
}

} // namespace

Config g_config;

void loadConfig() {
  auto *outputDir = getenv("SYMCC_OUTPUT_DIR");
  if (outputDir != nullptr)
    g_config.outputDir = outputDir;

  auto *inputFile = getenv("SYMCC_INPUT_FILE");
  if (inputFile != nullptr)
    g_config.input = FileInput{inputFile};

  auto *memoryInput = getenv("SYMCC_MEMORY_INPUT");
  if (memoryInput != nullptr && checkFlagString(memoryInput)) {
    if (std::holds_alternative<FileInput>(g_config.input))
      throw std::runtime_error{
          "Can't enable file and memory input at the same time"};

    g_config.input = MemoryInput{};
  }

  auto *fullyConcrete = getenv("SYMCC_NO_SYMBOLIC_INPUT");
  if (fullyConcrete != nullptr && checkFlagString(fullyConcrete))
    g_config.input = NoInput{};

  auto *logFile = getenv("SYMCC_LOG_FILE");
  if (logFile != nullptr)
    g_config.logFile = logFile;

  auto *pruning = getenv("SYMCC_ENABLE_LINEARIZATION");
  if (pruning != nullptr)
    g_config.pruning = checkFlagString(pruning);

  auto *aflCoverageMap = getenv("SYMCC_AFL_COVERAGE_MAP");
  if (aflCoverageMap != nullptr)
    g_config.aflCoverageMap = aflCoverageMap;

  auto *garbageCollectionThreshold = getenv("SYMCC_GC_THRESHOLD");
  if (garbageCollectionThreshold != nullptr) {
    try {
      g_config.garbageCollectionThreshold =
          std::stoul(garbageCollectionThreshold);
    } catch (std::invalid_argument &) {
      std::stringstream msg;
      msg << "Can't convert " << garbageCollectionThreshold << " to an integer";
      throw std::runtime_error(msg.str());
    } catch (std::out_of_range &) {
      std::stringstream msg;
      msg << "The GC threshold must be between 0 and "
          << std::numeric_limits<size_t>::max();
      throw std::runtime_error(msg.str());
    }
  }

  auto *randomSeedStr = getenv("SYMCC_RANDOM_SEED");
  if (randomSeedStr) {
    try {
      size_t pos;
      g_config.randomSeed = std::make_optional(std::stoul(randomSeedStr, &pos));
      if (pos != std::string(randomSeedStr).size()) {
        throw std::runtime_error("SYMCC_RANDOM_SEED should be a valid integer");
      }
    } catch (std::invalid_argument &) {
      throw std::runtime_error("SYMCC_RANDOM_SEED should be a valid integer");
    }
  }

  auto *symbolicRanges = getenv("SYMCC_SYMBOLIC_RANGES");
  if (symbolicRanges != nullptr) {
    g_config.symbolicRangesRaw = symbolicRanges;
    g_config.symbolicRanges = parseSymbolicRanges(g_config.symbolicRangesRaw);
    g_config.hasSymbolicRanges = true;
  }

  auto *selectiveMode = getenv("SYMCC_SELECTIVE_MODE");
  if (selectiveMode != nullptr) {
    g_config.selectiveMode = parseSelectiveMode(selectiveMode);
  }

  auto *selectiveFallbackMode = getenv("SYMCC_SELECTIVE_FALLBACK_MODE");
  if (selectiveFallbackMode != nullptr) {
    const std::string trimmed = trimAsciiWhitespace(selectiveFallbackMode);
    if (!trimmed.empty()) {
      const SelectiveMode fb = parseSelectiveMode(trimmed);
      if (fb != SelectiveMode::Dst1ResponseFull) {
        failConfig("Unsupported SYMCC_SELECTIVE_FALLBACK_MODE '" + trimmed +
                   "' (supported: dst1_response_full)");
      }
      g_config.selectiveFallbackMode = fb;
    }
  }

  auto *responseIndex = getenv("SYMCC_SELECTIVE_RESPONSE_INDEX");
  if (responseIndex != nullptr) {
    g_config.selectiveResponseIndices = parseResponseIndices(responseIndex);
  }

  auto *statsFile = getenv("SYMCC_SELECTIVE_STATS_FILE");
  if (statsFile != nullptr && *statsFile != '\0') {
    g_config.selectiveStatsFile = statsFile;
  }

  auto *selectiveDebug = getenv("SYMCC_SELECTIVE_DEBUG");
  if (selectiveDebug != nullptr) {
    g_config.selectiveDebug = checkFlagString(selectiveDebug);
  }

  auto *solverTimeoutMs = getenv("SYMCC_SOLVER_TIMEOUT_MS");
  if (solverTimeoutMs != nullptr) {
    const std::string trimmed = trimAsciiWhitespace(solverTimeoutMs);
    const size_t ms = parseStrictSizeT(trimmed, "SYMCC_SOLVER_TIMEOUT_MS");
    if (ms == 0 || ms > 600000) {
      failConfig("SYMCC_SOLVER_TIMEOUT_MS must be in range 1..600000");
    }
    g_config.solverTimeoutMs = static_cast<unsigned>(ms);
  }

  auto *maxTotalSolverTimeMs = getenv("SYMCC_MAX_TOTAL_SOLVER_TIME_MS");
  if (maxTotalSolverTimeMs != nullptr) {
    const std::string trimmed = trimAsciiWhitespace(maxTotalSolverTimeMs);
    if (!trimmed.empty()) {
      const size_t ms =
          parseStrictSizeT(trimmed, "SYMCC_MAX_TOTAL_SOLVER_TIME_MS");
      if (ms == 0 || ms > 6000000) {
        failConfig("SYMCC_MAX_TOTAL_SOLVER_TIME_MS must be in range 1..6000000");
      }
      g_config.maxTotalSolverTimeMs = static_cast<uint64_t>(ms);
    }
  }

  auto *qsymContextSensitive = getenv("SYMCC_QSYM_CONTEXT_SENSITIVE");
  if (qsymContextSensitive != nullptr) {
    g_config.qsymContextSensitive = checkFlagString(qsymContextSensitive);
  }

  auto parseOptionalPositiveBound = [](const char *envName, size_t maxVal,
                                       std::optional<uint32_t> &dest) {
    auto *raw = getenv(envName);
    if (raw == nullptr)
      return;
    const std::string trimmed = trimAsciiWhitespace(raw);
    if (trimmed.empty())
      return;
    const size_t val = parseStrictSizeT(trimmed, envName);
    if (val == 0) {
      dest = std::nullopt;
      return;
    }
    if (val > maxVal) {
      failConfig(std::string(envName) + " must be in range 0.." +
                 std::to_string(maxVal));
    }
    dest = static_cast<uint32_t>(val);
  };

  parseOptionalPositiveBound("SYMCC_MAX_EXPR_MIX_SCORE", 10000,
                             g_config.maxExprMixScore);
  parseOptionalPositiveBound("SYMCC_MAX_EXPR_DEPTH", 10000,
                             g_config.maxExprDepth);
  parseOptionalPositiveBound("SYMCC_SITE_TIMEOUT_LIMIT", 10000,
                             g_config.siteTimeoutLimit);
  parseOptionalPositiveBound("SYMCC_MAX_CONSTRAINT_DEPS", 100000,
                             g_config.maxConstraintDeps);
}
