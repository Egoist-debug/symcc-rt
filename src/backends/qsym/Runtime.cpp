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
// Definitions that we need for the QSYM backend
//

#include "Runtime.h"
#include "GarbageCollection.h"

// C++
#if __has_include(<filesystem>)
#define HAVE_FILESYSTEM 1
#elif __has_include(<experimental/filesystem>)
#define HAVE_FILESYSTEM 0
#else
#error "We need either <filesystem> or the older <experimental/filesystem>."
#endif

#include <atomic>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <mutex>
#include <unordered_set>
#include <variant>

#include <llvm/ADT/APInt.h>

#if HAVE_FILESYSTEM
#include <filesystem>
#else
#include <experimental/filesystem>
#endif

#ifdef DEBUG_RUNTIME
#include <chrono>
#endif

// C
#include <cstdint>
#include <cstdio>

// QSYM
#include <afl_trace_map.h>
#include <call_stack_manager.h>
#include <expr_builder.h>
#include <solver.h>

// LLVM
#include <llvm/ADT/APInt.h>
#include <llvm/ADT/ArrayRef.h>

// Runtime
#include <Config.h>
#include <LibcWrappers.h>
#include <SelectiveInput.h>
#include <Shadow.h>

namespace qsym {

ExprBuilder *g_expr_builder;
Solver *g_solver;
CallStackManager g_call_stack_manager;
z3::context *g_z3_context;

} // namespace qsym

namespace {

/// Indicate whether the runtime has been initialized.
std::once_flag g_init_once;

/// A mapping of all expressions that we have ever received from QSYM to the
/// corresponding shared pointers on the heap.
///
/// We can't expect C clients to handle std::shared_ptr, so we maintain a single
/// copy per expression in order to keep the expression alive. The garbage
/// collector decides when to release our shared pointer.
///
/// std::map seems to perform slightly better than std::unordered_map on our
/// workload.
std::map<SymExpr, qsym::ExprRef> allocatedExpressions;

qsym::ExprRef lookupExpression(SymExpr expr) {
  if (expr == nullptr)
    return nullptr;
  auto it = allocatedExpressions.find(expr);
  if (it == allocatedExpressions.end())
    return nullptr;
  return it->second;
}

SymExpr registerExpression(const qsym::ExprRef &expr,
                           bool enforceComplexityBounds = false) {
  if (expr == nullptr)
    return nullptr;

  if (enforceComplexityBounds && !expr->isConstant() && !expr->isBool() &&
      expr->kind() != qsym::Read) {
    if ((g_config.maxExprMixScore.has_value() &&
         static_cast<uint32_t>(expr->mixScore()) >
             *g_config.maxExprMixScore) ||
        (g_config.maxExprDepth.has_value() &&
         static_cast<uint32_t>(expr->depth()) > *g_config.maxExprDepth)) {
      selectiveInput().recordComplexityConcretized();
      return nullptr;
    }
  }

  SymExpr rawExpr = expr.get();

  if (allocatedExpressions.count(rawExpr) == 0) {
    // We don't know this expression yet. Create a copy of the shared pointer to
    // keep the expression alive.
    allocatedExpressions[rawExpr] = expr;
  }

  return rawExpr;
}

bool isBoolSort(const qsym::ExprRef &expr) {
  if (expr == nullptr)
    return false;
  if (expr->isBool() || qsym::isRelational(expr.get()))
    return true;
  if (expr->kind() == qsym::Ite && expr->num_children() >= 2)
    return isBoolSort(expr->getChild(1));
  return false;
}

qsym::ExprRef ensureBitVec(const qsym::ExprRef &expr) {
  if (isBoolSort(expr))
    return qsym::g_expr_builder->boolToBit(expr, 1);
  return expr;
}

qsym::ExprRef ensureBool(const qsym::ExprRef &expr) {
  if (isBoolSort(expr))
    return expr;
  if (expr->bits() == 1)
    return qsym::g_expr_builder->bitToBool(expr);
  return qsym::g_expr_builder->createDistinct(
      expr, qsym::g_expr_builder->createConstant(0, expr->bits()));
}

/// The user-provided test case handler, if any.
///
/// If the user doesn't register a handler, we use QSYM's default behavior of
/// writing the test case to a file in the output directory.
TestCaseHandler g_test_case_handler = nullptr;

/// A QSYM solver that doesn't require the entire input on initialization.
class EnhancedQsymSolver : public qsym::Solver {
  // Warning!
  //
  // Before we can override methods of qsym::Solver, we need to declare them
  // virtual because the QSYM code refers to the solver with a pointer of type
  // qsym::Solver*; for non-virtual methods, it will always choose the
  // implementation of the base class. Beware that making a method virtual adds
  // a small performance overhead and requires us to change QSYM code.
  //
  // Subclassing the QSYM solver is ugly but helps us to avoid making too many
  // changes in the QSYM codebase.

public:
  EnhancedQsymSolver()
      : qsym::Solver("/dev/null", g_config.outputDir, g_config.aflCoverageMap) {
    if (g_config.solverTimeoutMs.has_value()) {
      z3::params p(context_);
      p.set(":timeout", *g_config.solverTimeoutMs);
      solver_.set(p);
      setSolverTimeoutMs(*g_config.solverTimeoutMs);
    }
    if (g_config.maxTotalSolverTimeMs.has_value()) {
      setMaxTotalSolverTimeMs(*g_config.maxTotalSolverTimeMs);
    }
    if (g_config.siteTimeoutLimit.has_value()) {
      setSiteTimeoutLimit(*g_config.siteTimeoutLimit);
    }
    if (g_config.maxConstraintDeps.has_value()) {
      setMaxConstraintDeps(*g_config.maxConstraintDeps);
    }
    setContextSensitive(g_config.qsymContextSensitive);
  }

  void pushInputByte(size_t offset, uint8_t value) {
    if (inputs_.size() <= offset) {
      inputs_.resize(offset + 1);
    }
    inputs_[offset] = value;
  }

  void pushPathConstraint(qsym::ExprRef constraint, bool taken,
                          uintptr_t siteId) {
    if (selectiveInput().inputRejected() || solverBudgetExhausted()) {
      return;
    }
    if (!selectiveInput().candidatesReady()) {
      pendingConstraints_.push_back({std::move(constraint), taken, siteId});
      return;
    }
    addJcc(std::move(constraint), taken, siteId);
    selectiveInput().updateSolverDefenseStats(
        skippedIntractableSites(), skippedHighDepConstraints(),
        solverTimeouts(), cooledDownSiteCount());
    selectiveInput().recordConstraint(solving_time_);
  }

  void publishPendingCandidates() {
    if (selectiveInput().inputRejected() || solverBudgetExhausted()) {
      pendingConstraints_.clear();
      return;
    }
    if (!selectiveInput().candidatesReady()) {
      return;
    }
    // Keep expressions alive independently of shadow GC until all input bytes
    // are available. Both output files and callbacks then use the same solver.
    auto pending = std::move(pendingConstraints_);
    pendingConstraints_.clear();
    for (const auto &entry : pending) {
      if (solverBudgetExhausted()) {
        break;
      }
      pushPathConstraint(entry.constraint, entry.taken, entry.siteId);
    }
  }

  void saveValues(const std::string &suffix) override {
    if (auto handler = g_test_case_handler) {
      auto values = getConcreteValues();
      // The test-case handler may be instrumented, so let's call it with
      // argument expressions to meet instrumented code's expectations.
      // Otherwise, we might end up erroneously using whatever expression was
      // last registered for a function parameter.
      _sym_set_parameter_expression(0, nullptr);
      _sym_set_parameter_expression(1, nullptr);
      handler(values.data(), values.size());
      selectiveInput().recordTestcaseGenerated(solving_time_);
    } else {
      const INT32 before = num_generated_;
      Solver::saveValues(suffix);
      if (num_generated_ > before) {
        selectiveInput().recordTestcaseGenerated(solving_time_);
      }
    }
  }

private:
  struct PendingConstraint {
    qsym::ExprRef constraint;
    bool taken;
    uintptr_t siteId;
  };

  std::vector<PendingConstraint> pendingConstraints_;
};

EnhancedQsymSolver *g_enhanced_solver;

} // namespace

using namespace qsym;

#if HAVE_FILESYSTEM
namespace fs = std::filesystem;
#else
namespace fs = std::experimental::filesystem;
#endif

void _sym_initialize(void) {
  std::call_once(g_init_once, []() {
    loadConfig();
    initLibcWrappers();
    initSelectiveInput();
    std::cerr << "This is SymCC running with the QSYM backend" << std::endl;
    if (std::holds_alternative<NoInput>(g_config.input)) {
      std::cerr
          << "Performing fully concrete execution (i.e., without symbolic input)"
          << std::endl;
      return;
    }

    // Check the output directory
    if (!fs::exists(g_config.outputDir) ||
        !fs::is_directory(g_config.outputDir)) {
      std::cerr << "Error: the output directory " << g_config.outputDir
                << " (configurable via SYMCC_OUTPUT_DIR) does not exist."
                << std::endl;
      exit(-1);
    }

    if (g_config.randomSeed) {
      z3::set_param("smt.random_seed",
                    std::to_string(g_config.randomSeed.value()).c_str());
    }

    g_z3_context = new z3::context{};
    g_enhanced_solver = new EnhancedQsymSolver{};
    g_solver = g_enhanced_solver; // for QSYM-internal use
    selectiveInput().seedPreloadedBytesToSolver();
    g_expr_builder = g_config.pruning ? PruneExprBuilder::create()
                                      : SymbolicExprBuilder::create();
  });
}

SymExpr _sym_build_integer(uint64_t value, uint8_t bits) {
  if (qsym::g_expr_builder == nullptr)
    return nullptr;
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  // QSYM's API takes uintptr_t, so we need to be careful when compiling for
  // 32-bit systems: the compiler would helpfully truncate our uint64_t to fit
  // into 32 bits.
  if constexpr (sizeof(uint64_t) == sizeof(uintptr_t)) {
    // 64-bit case: all good.
    return registerExpression(g_expr_builder->createConstant(value, bits));
  } else {
    // 32-bit case: use the regular API if possible, otherwise create an
    // llvm::APInt.
    if (uintptr_t value32 = value; value32 == value)
      return registerExpression(g_expr_builder->createConstant(value32, bits));

    return registerExpression(
        g_expr_builder->createConstant({64, value}, bits));
  }
}

SymExpr _sym_build_integer128(uint64_t high, uint64_t low) {
  if (qsym::g_expr_builder == nullptr)
    return nullptr;
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  std::array<uint64_t, 2> words = {low, high};
  return registerExpression(g_expr_builder->createConstant({128, words}, 128));
}

SymExpr _sym_build_integer_from_buffer(void *buffer, unsigned num_bits) {
  if (qsym::g_expr_builder == nullptr)
    return nullptr;
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  assert(num_bits % 64 == 0);
  return registerExpression(g_expr_builder->createConstant(
      {num_bits, num_bits / 64, (uint64_t *)buffer}, num_bits));
}

SymExpr _sym_build_null_pointer() {
  if (qsym::g_expr_builder == nullptr)
    return nullptr;
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  return registerExpression(
      g_expr_builder->createConstant(0, sizeof(uintptr_t) * 8));
}

SymExpr _sym_build_true() {
  if (qsym::g_expr_builder == nullptr)
    return nullptr;
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  return registerExpression(g_expr_builder->createTrue());
}

SymExpr _sym_build_false() {
  if (qsym::g_expr_builder == nullptr)
    return nullptr;
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  return registerExpression(g_expr_builder->createFalse());
}

SymExpr _sym_build_bool(bool value) {
  if (qsym::g_expr_builder == nullptr)
    return nullptr;
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  return registerExpression(g_expr_builder->createBool(value));
}

#define DEF_BV_BINARY_EXPR_BUILDER(name, qsymName)                             \
  SymExpr _sym_build_##name(SymExpr a, SymExpr b) {                            \
    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());                \
    auto lhs = lookupExpression(a);                                            \
    auto rhs = lookupExpression(b);                                            \
    if (!lhs || !rhs)                                                          \
      return nullptr;                                                          \
    return registerExpression(                                                 \
        g_expr_builder->create##qsymName(ensureBitVec(lhs),                    \
                                         ensureBitVec(rhs)),                   \
        true);                                                                 \
  }

#define DEF_EQ_BINARY_EXPR_BUILDER(name, qsymName)                             \
  SymExpr _sym_build_##name(SymExpr a, SymExpr b) {                            \
    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());                \
    auto lhs = lookupExpression(a);                                            \
    auto rhs = lookupExpression(b);                                            \
    if (!lhs || !rhs)                                                          \
      return nullptr;                                                          \
    if (isBoolSort(lhs) != isBoolSort(rhs)) {                                  \
      lhs = ensureBool(lhs);                                                   \
      rhs = ensureBool(rhs);                                                   \
    }                                                                          \
    return registerExpression(g_expr_builder->create##qsymName(lhs, rhs),      \
                              true);                                           \
  }

#define DEF_BOOL_BINARY_EXPR_BUILDER(name, qsymName)                           \
  SymExpr _sym_build_##name(SymExpr a, SymExpr b) {                            \
    std::lock_guard<std::recursive_mutex> lock(runtimeMutex());                \
    auto lhs = lookupExpression(a);                                            \
    auto rhs = lookupExpression(b);                                            \
    if (!lhs || !rhs)                                                          \
      return nullptr;                                                          \
    return registerExpression(                                                 \
        g_expr_builder->create##qsymName(ensureBool(lhs), ensureBool(rhs)),    \
        true);                                                                 \
  }

DEF_BV_BINARY_EXPR_BUILDER(add, Add)
DEF_BV_BINARY_EXPR_BUILDER(sub, Sub)
DEF_BV_BINARY_EXPR_BUILDER(mul, Mul)
DEF_BV_BINARY_EXPR_BUILDER(unsigned_div, UDiv)
DEF_BV_BINARY_EXPR_BUILDER(signed_div, SDiv)
DEF_BV_BINARY_EXPR_BUILDER(unsigned_rem, URem)
DEF_BV_BINARY_EXPR_BUILDER(signed_rem, SRem)

DEF_BV_BINARY_EXPR_BUILDER(shift_left, Shl)
DEF_BV_BINARY_EXPR_BUILDER(logical_shift_right, LShr)
DEF_BV_BINARY_EXPR_BUILDER(arithmetic_shift_right, AShr)

DEF_BV_BINARY_EXPR_BUILDER(signed_less_than, Slt)
DEF_BV_BINARY_EXPR_BUILDER(signed_less_equal, Sle)
DEF_BV_BINARY_EXPR_BUILDER(signed_greater_than, Sgt)
DEF_BV_BINARY_EXPR_BUILDER(signed_greater_equal, Sge)
DEF_BV_BINARY_EXPR_BUILDER(unsigned_less_than, Ult)
DEF_BV_BINARY_EXPR_BUILDER(unsigned_less_equal, Ule)
DEF_BV_BINARY_EXPR_BUILDER(unsigned_greater_than, Ugt)
DEF_BV_BINARY_EXPR_BUILDER(unsigned_greater_equal, Uge)
DEF_EQ_BINARY_EXPR_BUILDER(equal, Equal)
DEF_EQ_BINARY_EXPR_BUILDER(not_equal, Distinct)

DEF_BOOL_BINARY_EXPR_BUILDER(bool_and, LAnd)
DEF_BV_BINARY_EXPR_BUILDER(and, And)
DEF_BOOL_BINARY_EXPR_BUILDER(bool_or, LOr)
DEF_BV_BINARY_EXPR_BUILDER(or, Or)
DEF_BOOL_BINARY_EXPR_BUILDER(bool_xor, Distinct)
DEF_BV_BINARY_EXPR_BUILDER(xor, Xor)

#undef DEF_BV_BINARY_EXPR_BUILDER
#undef DEF_EQ_BINARY_EXPR_BUILDER
#undef DEF_BOOL_BINARY_EXPR_BUILDER

SymExpr _sym_build_neg(SymExpr expr) {
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  auto e = lookupExpression(expr);
  if (!e)
    return nullptr;
  return registerExpression(g_expr_builder->createNeg(ensureBitVec(e)), true);
}

SymExpr _sym_build_not(SymExpr expr) {
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  auto e = lookupExpression(expr);
  if (!e)
    return nullptr;
  return registerExpression(g_expr_builder->createNot(ensureBitVec(e)), true);
}

SymExpr _sym_build_ite(SymExpr cond, SymExpr a, SymExpr b) {
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  auto c = lookupExpression(cond);
  auto true_expr = lookupExpression(a);
  auto false_expr = lookupExpression(b);
  if (!c || !true_expr || !false_expr)
    return nullptr;
  auto cond_expr = ensureBool(c);
  if (isBoolSort(true_expr) != isBoolSort(false_expr)) {
    true_expr = ensureBitVec(true_expr);
    false_expr = ensureBitVec(false_expr);
  }
  return registerExpression(
      g_expr_builder->createIte(cond_expr, true_expr, false_expr), true);
}

SymExpr _sym_build_three_way_compare(SymExpr left, uint8_t operand_bits,
                                     SymExpr right, uint8_t result_bits,
                                     int is_signed) {
  if (left == nullptr || right == nullptr || operand_bits == 0 ||
      operand_bits > 64 || result_bits < 2 || result_bits > 64) {
    return nullptr;
  }

  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  auto lhs = lookupExpression(left);
  auto rhs = lookupExpression(right);
  if (!lhs || !rhs)
    return nullptr;
  auto left_expr = ensureBitVec(lhs);
  auto right_expr = ensureBitVec(rhs);
  if (left_expr->bits() != operand_bits ||
      right_expr->bits() != operand_bits) {
    return nullptr;
  }

  auto less = is_signed ? g_expr_builder->createSlt(left_expr, right_expr)
                        : g_expr_builder->createUlt(left_expr, right_expr);
  auto equal = g_expr_builder->createEqual(left_expr, right_expr);
  auto minus_one = g_expr_builder->createConstant(
      llvm::APInt(result_bits, -1, true), result_bits);
  auto zero = g_expr_builder->createConstant(0, result_bits);
  auto one = g_expr_builder->createConstant(1, result_bits);
  auto nonnegative = g_expr_builder->createIte(equal, zero, one);
  return registerExpression(
      g_expr_builder->createIte(less, minus_one, nonnegative), true);
}

SymExpr _sym_build_sext(SymExpr expr, uint8_t bits) {
  if (expr == nullptr)
    return nullptr;

  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  auto e = lookupExpression(expr);
  if (!e)
    return nullptr;
  auto bv = ensureBitVec(e);
  return registerExpression(g_expr_builder->createSExt(bv, bits + bv->bits()),
                            true);
}

SymExpr _sym_build_zext(SymExpr expr, uint8_t bits) {
  if (expr == nullptr)
    return nullptr;

  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  auto e = lookupExpression(expr);
  if (!e)
    return nullptr;
  auto bv = ensureBitVec(e);
  return registerExpression(g_expr_builder->createZExt(bv, bits + bv->bits()),
                            true);
}

SymExpr _sym_build_trunc(SymExpr expr, uint8_t bits) {
  if (expr == nullptr)
    return nullptr;

  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  auto e = lookupExpression(expr);
  if (!e)
    return nullptr;
  return registerExpression(g_expr_builder->createTrunc(ensureBitVec(e), bits),
                            true);
}

void _sym_push_path_constraint(SymExpr constraint, int taken,
                               uintptr_t site_id) {
  if (constraint == nullptr)
    return;

  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  auto c = lookupExpression(constraint);
  if (!c)
    return;
  g_enhanced_solver->pushPathConstraint(ensureBool(c), taken != 0, site_id);
}

void _sym_record_input_byte(size_t offset, uint8_t value) {
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  if (g_enhanced_solver != nullptr) {
    g_enhanced_solver->pushInputByte(offset, value);
  }
}

void _sym_publish_pending_candidates(void) {
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  if (g_enhanced_solver != nullptr) {
    g_enhanced_solver->publishPendingCandidates();
  }
}

SymExpr _sym_get_input_byte(size_t offset, uint8_t value) {
  if (qsym::g_expr_builder == nullptr)
    return nullptr;
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  if (g_enhanced_solver != nullptr) {
    g_enhanced_solver->pushInputByte(offset, value);
  }
  return registerExpression(g_expr_builder->createRead(offset));
}

SymExpr _sym_concat_helper(SymExpr a, SymExpr b) {
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  auto lhs = lookupExpression(a);
  auto rhs = lookupExpression(b);
  if (!lhs || !rhs)
    return nullptr;
  return registerExpression(
      g_expr_builder->createConcat(ensureBitVec(lhs), ensureBitVec(rhs)), true);
}

SymExpr _sym_extract_helper(SymExpr expr, size_t first_bit, size_t last_bit) {
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  auto e = lookupExpression(expr);
  if (!e)
    return nullptr;
  return registerExpression(
      g_expr_builder->createExtract(ensureBitVec(e), last_bit,
                                    first_bit - last_bit + 1),
      true);
}

size_t _sym_bits_helper(SymExpr expr) {
  if (expr == nullptr)
    return 0;
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  auto e = lookupExpression(expr);
  return e ? e->bits() : 0;
}

SymExpr _sym_build_bool_to_bit(SymExpr expr) {
  if (expr == nullptr)
    return nullptr;

  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  auto e = lookupExpression(expr);
  if (!e)
    return nullptr;
  return registerExpression(ensureBitVec(e), true);
}

//
// Floating-point operations (unsupported in QSYM)
//

// Even if we don't generally support operations on floats in this backend, we
// need dummy implementations of a few functions to help the parts of the
// instrumentation that deal with structures; if structs contain floats, the
// instrumentation expects to be able to create bit-vector expressions for
// them.

SymExpr _sym_build_float(double, int is_double) {
  if (qsym::g_expr_builder == nullptr)
    return nullptr;
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  // We create an all-zeros bit vector, mainly to capture the length of the
  // value. This is compatible with our dummy implementation of
  // _sym_build_float_to_bits.
  return registerExpression(
      g_expr_builder->createConstant(0, is_double ? 64 : 32));
}

SymExpr _sym_build_float_to_bits(SymExpr expr) { return expr; }

#define UNSUPPORTED(prototype)                                                 \
  prototype { return nullptr; }

UNSUPPORTED(SymExpr _sym_build_fp_add(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_fp_sub(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_fp_mul(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_fp_div(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_fp_rem(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_fp_abs(SymExpr))
UNSUPPORTED(SymExpr _sym_build_fp_neg(SymExpr))
UNSUPPORTED(SymExpr _sym_build_float_ordered_greater_than(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_float_ordered_greater_equal(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_float_ordered_less_than(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_float_ordered_less_equal(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_float_ordered_equal(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_float_ordered_not_equal(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_float_ordered(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_float_unordered(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_float_unordered_greater_than(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_float_unordered_greater_equal(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_float_unordered_less_than(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_float_unordered_less_equal(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_float_unordered_equal(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_float_unordered_not_equal(SymExpr, SymExpr))
UNSUPPORTED(SymExpr _sym_build_int_to_float(SymExpr, int, int))
UNSUPPORTED(SymExpr _sym_build_float_to_float(SymExpr, int))
UNSUPPORTED(SymExpr _sym_build_bits_to_float(SymExpr, int))
UNSUPPORTED(SymExpr _sym_build_float_to_signed_integer(SymExpr, uint8_t))
UNSUPPORTED(SymExpr _sym_build_float_to_unsigned_integer(SymExpr, uint8_t))

#undef UNSUPPORTED
#undef H

//
// Call-stack tracing
//

void _sym_notify_call(uintptr_t site_id) {
  if (std::holds_alternative<NoInput>(g_config.input))
    return;
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  g_call_stack_manager.visitCall(site_id);
}

void _sym_notify_ret(uintptr_t site_id) {
  if (std::holds_alternative<NoInput>(g_config.input))
    return;
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  g_call_stack_manager.visitRet(site_id);
}

void _sym_notify_basic_block(uintptr_t site_id) {
  if (std::holds_alternative<NoInput>(g_config.input))
    return;
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  g_call_stack_manager.visitBasicBlock(site_id);
}

//
// Debugging
//

const char *_sym_expr_to_string(SymExpr expr) {
  thread_local char buffer[4096];

  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  auto expr_string = expr->toString();
  auto copied = expr_string.copy(
      buffer, std::min(expr_string.length(), sizeof(buffer) - 1));
  buffer[copied] = '\0';

  return buffer;
}

bool _sym_feasible(SymExpr expr) {
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  auto cond = ensureBool(allocatedExpressions.at(expr));
  cond->simplify();

  g_solver->push();
  g_solver->add(cond->toZ3Expr());
  bool feasible = (g_solver->check() == z3::sat);
  g_solver->pop();

  return feasible;
}

//
// Garbage collection
//

void _sym_collect_garbage() {
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  if (allocatedExpressions.size() < g_config.garbageCollectionThreshold)
    return;

#ifdef DEBUG_RUNTIME
  auto start = std::chrono::high_resolution_clock::now();
#endif

  auto reachableExpressions = collectReachableExpressions();
  for (auto expr_it = allocatedExpressions.begin();
       expr_it != allocatedExpressions.end();) {
    if (reachableExpressions.count(expr_it->first) == 0) {
      expr_it = allocatedExpressions.erase(expr_it);
    } else {
      ++expr_it;
    }
  }

#ifdef DEBUG_RUNTIME
  auto end = std::chrono::high_resolution_clock::now();

  std::cerr << "After garbage collection: " << allocatedExpressions.size()
            << " expressions remain" << std::endl
            << "\t(collection took "
            << std::chrono::duration_cast<std::chrono::milliseconds>(end -
                                                                     start)
                   .count()
            << " milliseconds)" << std::endl;
#endif
}

//
// Test-case handling
//

void symcc_set_test_case_handler(TestCaseHandler handler) {
  std::lock_guard<std::recursive_mutex> lock(runtimeMutex());
  g_test_case_handler = handler;
}
