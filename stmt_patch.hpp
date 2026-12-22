// Copyright (c) 2019-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

/**
 * @file stmt_patch.hpp
 * @brief Which instructions a pseudocode statement stands for (what "patch statement" NOPs).
 *
 * The source is Hex-Rays' own statement -> instructions map, cfunc_t::get_boundaries(): it starts
 * from the items' addresses and attaches every other instruction of the function (argument setup,
 * stack cleanup, inlined helpers) to a statement. Item addresses alone miss those and can pick an
 * instruction another statement also needs. The map is a heuristic, so the plan keeps (never NOPs):
 *   - instructions also owned by a statement that is not being patched (shared values);
 *   - control flow (jumps, returns: basic-block ends), which belongs to the enclosing structure;
 *   - the epilog (INS_EPILOG);
 * and, for the instructions the map ADDS beyond the statement's own items (its heuristic attaches
 * an instruction to the nearest preceding statement, so a neighbour's interleaved code can land here):
 *   - one whose result does not feed an instruction being patched -- argument setup does (`lea eax`
 *     -> `push eax`); a neighbour's interleaved store (`mov [ebp+v7+2], al` of a strcpy) does not;
 *   - one whose result register is read later, outside the patch, before being overwritten
 *     (e.g. `mov esi, ds:Import` that later `call esi` statements still use);
 *   - stack-pointer changes that would leave the patch unbalanced (a register save `push esi`).
 * If the patch still changes the stack pointer, it is refused (nothing NOPed) rather than
 * corrupting the stack: the NOPed instructions' SP deltas (IDA's stack analysis) must sum to 0.
 * Header-only so the plugin and the headless tests share it.
 */
#pragma once

#include <map>
#include <set>
#include <vector>

#include <bytes.hpp>
#include <frame.hpp>
#include <funcs.hpp>
#include <hexrays.hpp>
#include <idp.hpp>
#include <ua.hpp>
#include <libidacpp/hexrays/hexrays.hpp>

namespace strikeout
{
    /// Instruction start -> size.
    using insn_map_t = std::map<ea_t, int>;

    /// What patching a set of statements does: `nop` is NOPed; the rest is reported and left alone.
    struct patch_plan_t
    {
        insn_map_t          nop;      ///< instructions to NOP
        std::vector<ea_t>   shared;   ///< kept: also owned by a statement not being patched
        std::vector<ea_t>   flow;     ///< kept: jumps / returns of the enclosing structure
        std::vector<ea_t>   live;     ///< kept: its result is still read after the statement
        std::vector<ea_t>   unrelated;///< kept: added by the map but feeds nothing being patched
        std::vector<ea_t>   stack;    ///< kept: would unbalance the stack pointer
        bool                refused = false;  ///< nothing NOPed: the stack could not be balanced
    };

    /// Addresses the statements' own ctree items carry (the seed of Hex-Rays' boundaries map).
    inline std::set<ea_t> item_eas(const std::set<const cinsn_t*>& stmts)
    {
        struct visitor_t : public ctree_visitor_t
        {
            std::set<ea_t>& out;
            explicit visitor_t(std::set<ea_t>& o) : ctree_visitor_t(CV_FAST), out(o) {}
            int idaapi visit_insn(cinsn_t* i) override { if (i->ea != BADADDR) out.insert(i->ea); return 0; }
            int idaapi visit_expr(cexpr_t* e) override { if (e->ea != BADADDR) out.insert(e->ea); return 0; }
        };
        std::set<ea_t> out;
        for (auto* s : stmts)
        {
            visitor_t v(out);
            v.apply_to((citem_t*)s, nullptr);
        }
        return out;
    }

    /// Registers an instruction writes / reads (explicit register operands, and the registers
    /// that form memory operands). Processor-neutral through the canonical feature bits.
    inline void insn_regs(const insn_t& ins, std::set<int>* writes, std::set<int>* reads)
    {
        uint32 feature = ins.get_canon_feature(PH);
        for (int i = 0; i < UA_MAXOP && ins.ops[i].type != o_void; ++i)
        {
            const op_t& op = ins.ops[i];
            if (op.type == o_reg)
            {
                if (writes != nullptr && has_cf_chg(feature, i))
                    writes->insert(op.reg);
                if (reads != nullptr && has_cf_use(feature, i))
                    reads->insert(op.reg);
            }
            else if (reads != nullptr && (op.type == o_phrase || op.type == o_displ))
            {
                reads->insert(op.reg);
            }
        }
    }

    /// Who reads the registers `ins` writes, before they are overwritten: an instruction in
    /// `patched` (the value feeds the statement) and/or one outside it (the value is still used).
    /// A linear scan in address order: conservative, cheap.
    struct readers_t { bool patched = false; bool outside = false; };
    inline readers_t result_readers(func_t* pfn, const insn_t& ins, const std::set<ea_t>& patched)
    {
        readers_t out;
        std::set<int> written;
        insn_regs(ins, &written, nullptr);
        func_item_iterator_t fii;
        for (bool ok = !written.empty() && fii.set(pfn, ins.ea + ins.size); ok && !written.empty(); ok = fii.next_code())
        {
            ea_t ea = fii.current();
            if (!is_code(get_flags(ea)))
                continue;
            insn_t j;
            if (decode_insn(&j, ea) <= 0)
                continue;
            std::set<int> r, w;
            insn_regs(j, &w, &r);
            bool in_patch = patched.count(ea) != 0;
            for (int reg : r)
                if (written.count(reg) != 0)
                    (in_patch ? out.patched : out.outside) = true;
            if (out.outside)
                break;
            if (!in_patch)   // a NOPed instruction no longer overwrites anything
                for (int reg : w)
                    written.erase(reg);
        }
        return out;
    }

    /// How the instruction at `ea` changes the stack pointer. IDA records a change point AFTER the
    /// instruction that causes it (push at X: -4 recorded at X+size), so this is spd(after) - spd(at).
    inline sval_t sp_delta(func_t* pfn, ea_t ea)
    {
        insn_t ins;
        if (decode_insn(&ins, ea) <= 0)
            return 0;
#if IDA_SDK_VERSION >= 940
        return get_func_spd(pfn->start_ea, ea + ins.size) - get_func_spd(pfn->start_ea, ea);
#else   // get_func_spd() is new in 9.4; get_spd() (deprecated since) is the same query
        return get_spd(pfn, ea + ins.size) - get_spd(pfn, ea);
#endif
    }

    /// `stmt` and every statement nested in it.
    inline void collect_stmts(const cinsn_t* stmt, std::set<const cinsn_t*>& out)
    {
        struct visitor_t : public ctree_visitor_t
        {
            std::set<const cinsn_t*>& out;
            explicit visitor_t(std::set<const cinsn_t*>& o) : ctree_visitor_t(CV_FAST | CV_INSNS), out(o) {}
            int idaapi visit_insn(cinsn_t* ins) override { out.insert(ins); return 0; }
        } v(out);
        v.apply_to((citem_t*)stmt, nullptr);
    }

    /// Plan the patch of `stmts` (and their children) from cfunc_t::get_boundaries().
    inline patch_plan_t plan_patch(cfunc_t* cfunc, const std::vector<const cinsn_t*>& stmts)
    {
        std::set<const cinsn_t*> mine;
        for (auto* s : stmts)
            collect_stmts(s, mine);

        std::set<ea_t> heads_mine, heads_other;
        boundaries_t& bnd = cfunc->get_boundaries();
        for (auto p = boundaries_begin(&bnd); p != boundaries_end(&bnd); p = boundaries_next(p))
        {
            const cinsn_t* owner = boundaries_first(p);
            bool is_mine = owner != INS_EPILOG && mine.count(owner) != 0;
            const rangeset_t& rs = boundaries_second(p);
            for (size_t i = 0; i < rs.nranges(); ++i)
            {
                const range_t& r = rs.getrange(int(i));
                for (ea_t ea = r.start_ea; ea != BADADDR && ea < r.end_ea; ea = next_head(ea, r.end_ea))
                {
                    if (is_code(get_flags(ea)))
                        (is_mine ? heads_mine : heads_other).insert(ea);
                }
            }
        }

        patch_plan_t plan;
        for (ea_t ea : heads_mine)
        {
            insn_t ins;
            if (decode_insn(&ins, ea) <= 0)
                continue;
            if (heads_other.count(ea) != 0)
                plan.shared.push_back(ea);
            else if (is_basic_block_end(ins, false))
                plan.flow.push_back(ea);
            else
                plan.nop[ea] = int(ins.size);
        }

        // The map's own additions (not the statements' items) must not break the rest of the code.
        func_t* pfn = get_func(cfunc->entry_ea);
        if (pfn == nullptr || plan.nop.empty())
            return plan;
        const std::set<ea_t> own = item_eas(mine);
        auto patched = [&plan] {
            std::set<ea_t> s;
            for (auto& kv : plan.nop) s.insert(kv.first);
            return s;
        };
        // 1. the map's additions: keep what is still used later or feeds nothing being patched
        //    (stack-pointer changes are left to step 2), to a fixpoint: keeping one may make
        //    another's value needed, or leave another feeding nothing
        for (bool changed = true; changed; )
        {
            changed = false;
            std::set<ea_t> now = patched();
            for (auto it = plan.nop.begin(); it != plan.nop.end(); )
            {
                insn_t ins;
                std::vector<ea_t>* keep = nullptr;
                if (own.count(it->first) == 0 && decode_insn(&ins, it->first) > 0 && sp_delta(pfn, it->first) == 0)
                {
                    readers_t r = result_readers(pfn, ins, now);
                    if (r.outside)
                        keep = &plan.live;
                    else if (!r.patched)
                        keep = &plan.unrelated;
                }
                if (keep != nullptr)
                {
                    keep->push_back(it->first);
                    it = plan.nop.erase(it);
                    changed = true;
                }
                else
                {
                    ++it;
                }
            }
        }
        // 2. the stack pointer: NOPed instructions must change it by 0 in total
        sval_t total = 0;
        for (auto& kv : plan.nop)
            total += sp_delta(pfn, kv.first);
        for (auto it = plan.nop.begin(); total != 0 && it != plan.nop.end(); )
        {
            sval_t d = sp_delta(pfn, it->first);
            if (d != 0 && own.count(it->first) == 0 && qabs(total - d) < qabs(total))
            {
                plan.stack.push_back(it->first);
                total -= d;
                it = plan.nop.erase(it);
            }
            else
            {
                ++it;
            }
        }
        if (total != 0)
        {
            for (auto& kv : plan.nop)
                plan.stack.push_back(kv.first);
            plan.nop.clear();
            plan.refused = true;
        }
        return plan;
    }

    /// The statement a pseudocode item belongs to: the one Del hides and "patch statement" NOPs.
    /// Never the item's own address: ctree_item_t::get_ea() is the referenced object for a name
    /// (the callee, an import) and BADADDR for anything else.
    inline const cinsn_t* stmt_of_item(cfunc_t* cfunc, const citem_t* item)
    {
        return item == nullptr ? nullptr : libidacpp::hexrays::get_stmt_insn(cfunc, item);
    }

    /// Ctrl-Shift-Del with no selection: the plan for the statement under the cursor. Empty when
    /// the item is in no statement. `stmt_ea` (optional) receives the statement's address.
    inline patch_plan_t plan_for_cursor_item(cfunc_t* cfunc, const citem_t* item, ea_t* stmt_ea = nullptr)
    {
        const cinsn_t* stmt = stmt_of_item(cfunc, item);
        if (stmt_ea != nullptr)
            *stmt_ea = stmt != nullptr ? stmt->ea : BADADDR;
        return stmt != nullptr ? plan_patch(cfunc, {stmt}) : patch_plan_t{};
    }

    /// The patch queue: the statements found at `stmt_eas` (their own addresses, as Del recorded
    /// them), patched together -- an instruction shared only among them is patched too.
    inline patch_plan_t plan_for_stmt_eas(cfunc_t* cfunc, const std::vector<ea_t>& stmt_eas)
    {
        struct finder_t : public ctree_visitor_t
        {
            std::set<ea_t> want;
            std::vector<const cinsn_t*> found;
            finder_t() : ctree_visitor_t(CV_FAST | CV_INSNS) {}
            int idaapi visit_insn(cinsn_t* ins) override
            {
                if (want.count(ins->ea) != 0 && ins->op != cit_block)
                    found.push_back(ins);
                return 0;
            }
        } f;
        f.want.insert(stmt_eas.begin(), stmt_eas.end());
        f.apply_to(&cfunc->body, nullptr);
        return f.found.empty() ? patch_plan_t{} : plan_patch(cfunc, f.found);
    }
}
