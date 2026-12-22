// Copyright (c) 2019-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

/*
StrikeOut: a plugin that allows you to delete ctree statements and patch the disassembly code.

When StrikeOut is active, you will see context menu items in the decompiler window.

(c) Elias Bachaalany <elias.bachaalany@gmail.com>
*/

#include "plugin.h"
#include "stmt_patch.hpp"
#include <memory>

using namespace libidacpp::hexrays;
using namespace libidacpp::bytes;
using namespace libidacpp::kernwin;

//-------------------------------------------------------------------------
struct strikeout_plg_t : public plugmod_t, event_listener_t
{
    actions_t                              actions{this};
    libidacpp::storage::netnode::ea_set_t     marked{STORE_NODE_NAME};
    eavec_t                                patchstmt_queue;

    strikeout_plg_t()
    {
        install_hexrays_callback(hr_callback, this);
        setup_actions();
    }

    static ssize_t idaapi hr_callback(void* ud, hexrays_event_t event, va_list va)
    {
        auto* plg = static_cast<strikeout_plg_t*>(ud);
        switch (event)
        {
            case hxe_populating_popup:
            {
                TWidget* w = va_arg(va, TWidget*);
                TPopupMenu* popup = va_arg(va, TPopupMenu*);
                plg->actions.on_hxe_popup(w, popup);
                break;
            }
            case hxe_maturity:
            {
                auto cfunc = va_arg(va, cfunc_t*);
                ctree_maturity_t maturity = va_argi(va, ctree_maturity_t);
                if (maturity == CMAT_FINAL)
                    plg->transform_ctree(cfunc);
                break;
            }
        }
        return 0;
    }

    ssize_t idaapi on_event(ssize_t code, va_list va) override
    {
        if (code == ui_finish_populating_widget_popup)
        {
            TWidget* w = va_arg(va, TWidget*);
            TPopupMenu* popup = va_arg(va, TPopupMenu*);
            actions.on_popup(w, popup);
        }
        return 0;
    }

    void setup_actions()
    {
        actions.popup_path("StrikeOut/");

        // Delete statement
        actions.add(ACTION_NAME_DELSTMT, "Delete statement")
            .shortcut("Del")
            .hxe_popup()
            .enable(enable::when_vdui_expr)
            .on_activate([this](auto* ctx) {
                vdui_t& vu = *get_widget_vdui(ctx->widget);
                ea_t stmt_ea = do_del_stmt(vu);
                if (stmt_ea != BADADDR)
                    marked.add(stmt_ea);
                vu.refresh_ctext();
                return 1;
            });

        // Patch disassembly code
        actions.add(ACTION_NAME_PATCHCODE, "Patch disassembly code")
            .shortcut("Ctrl-Shift-Del")
            .popup()
            .enable(enable::in_disasm_or_pseudocode)
            .on_activate([this](auto* ctx) {
                return do_patch_disasm_code(ctx->widget);
            });

        // Move line up
        actions.add(ACTION_NAME_DISASM_LINEUP, "Move line up")
            .shortcut("Alt-Shift-Up")
            .ida_popup()
            .enable(enable::in_disasm)
            .on_activate([this](auto* ctx) {
                return do_move_disasm_line(ctx->cur_ea, true);
            });

        // Move line down
        actions.add(ACTION_NAME_DISASM_LINEDOWN, "Move line down")
            .shortcut("Alt-Shift-Down")
            .ida_popup()
            .enable(enable::in_disasm)
            .on_activate([this](auto* ctx) {
                return do_move_disasm_line(ctx->cur_ea, false);
            });

        // Apply patch queue
        actions.add(ACTION_NAME_PATCHSTMT_FLUSH, "Apply patch statements queue")
            .shortcut("Alt-Shift-End")
            .hxe_popup()
            .enable(enable::when_vdui)
            .on_activate([this](auto* ctx) {
                vdui_t& vu = *get_widget_vdui(ctx->widget);
                if (do_flush_patch_stmt(vu) != 0)
                    vu.refresh_view(true);  // the bytes changed: decompile again
                return 0;
            });

        // Queue the current function's deleted statements for patching (they are shown again; the
        // queue is applied with "Apply patch statements queue")
        actions.add(ACTION_NAME_DEL2PATCH, "Queue deleted statements for patching")
            .shortcut("Alt-Shift-Ins")
            .popup()
            .enable(enable::in_disasm_or_pseudocode)
            .on_activate([this](auto* ctx) {
                do_transfer_to_patch_queue(ctx);
                // Hiding happens while the ctree is built (hxe_maturity): re-decompile so the
                // statements are back now -- and present when the queue is applied.
                if (auto* vu = get_widget_vdui(ctx->widget))
                    vu->refresh_view(true);
                return 1;
            });

        // === Clear submenu ===
        actions.popup_path("StrikeOut/Clear/");

        // Clear patch queue
        actions.add(ACTION_NAME_PATCHSTMT_CLEAR, "Clear patch statement queue")
            .shortcut("Alt-Shift-Del")
            .popup()
            .enable(enable::in_disasm_or_pseudocode)
            .on_activate([this](auto*) {
                patchstmt_queue.qclear();
                return 0;
            });

        // Clear all deleted statements
        actions.add(ACTION_NAME_DELSTMTS, "Clear all deleted statements")
            .hxe_popup()
            .enable(enable::when_vdui)
            .on_activate([this](auto* ctx) {
                vdui_t& vu = *get_widget_vdui(ctx->widget);
                marked.reset();
                clear_cached_cfuncs();  // other functions' cached ctrees still hide statements
                vu.refresh_view(true);
                return 1;
            });

        actions.popup_path();  // Clear popup path

        hook_event_listener(HT_UI, this);
    }

    virtual ~strikeout_plg_t()
    {
        remove_hexrays_callback(hr_callback, this);
    }

    bool idaapi run(size_t) override { return false; }

    void transform_ctree(cfunc_t* cfunc)
    {
        marked.load();
        if (marked.empty())
            return;

        cinsnptrvec_t stmts;
        ctreeparent_visitor_t helper;
        helper.apply_to(&cfunc->body, nullptr);

        collect_statements_by_eas(cfunc, marked.get(), stmts, &helper);
        filter_descendant_statements(cfunc, &helper, stmts);
        erase_statements(cfunc, stmts, &helper);
    }

    int do_move_disasm_line(ea_t ea, bool up)
    {
        code_snippet_t items[2];

        items[0] = code_snippet_t(up ? ea : next_head(ea, BADADDR));
        items[1] = code_snippet_t(up ? prev_head(ea, 0) : ea);

        if (!items[0] || !items[1])
        {
            msg("Cannot swap at %a\n", ea);
            return 0;
        }

        if (items[0].ea == items[1].ea)
            return 0;

        ea_t start_ea = items[1].ea;
        ea_t end_ea = items[0].ea + ea_t(items[0].size());

        auto old_auto = enable_auto(false);

        msg("Swapping....%a and %a\n", start_ea, end_ea);

        del_items(start_ea, 0, end_ea - start_ea);

        end_ea = items[0].paste(start_ea);
        ea = items[1].paste(end_ea);

        create_insn(start_ea);

        enable_auto(old_auto);
        auto_wait();

        ea_t navto = up ? start_ea : end_ea;
        jumpto(navto);

        return 1;
    }

    // Apply a patch plan: NOP its instructions, report what it kept and why; returns how many were
    // patched. No dialog: modal UI from here could let a queued Quit unload us mid-call (Q&A Q136).
    static uint apply_plan(const strikeout::patch_plan_t& plan)
    {
        uint n = 0;
        for (auto& kv : plan.nop)
        {
            if (kv.second == 0)
                continue;

            nop_range(kv.first, kv.first + kv.second);
            msg("Patching %a with %d byte(s)...\n", kv.first, kv.second);
            ++n;
        }
        for (ea_t ea : plan.shared)
            msg("Kept %a: another statement uses it too\n", ea);
        for (ea_t ea : plan.flow)
            msg("Kept %a: control flow of the enclosing statement\n", ea);
        for (ea_t ea : plan.live)
            msg("Kept %a: its value is still used after the statement\n", ea);
        for (ea_t ea : plan.unrelated)
            msg("Kept %a: not part of the statement's data flow\n", ea);
        if (plan.refused)
            msg("Not patched: NOPing these instructions would unbalance the stack\n");
        else
            for (ea_t ea : plan.stack)
                msg("Kept %a: it saves/restores the stack, not part of the statement\n", ea);
        return n;
    }

    int do_patch_disasm_code(TWidget* widget)
    {
        ea_t ea2;
        ea_t ea1 = get_selection_range(widget, &ea2, BWN_DISASM);
        if (ea1 != BADADDR)
        {
            msg("patched selection: %a .. %a\n", ea1, ea2);
            nop_range(ea1, ea2);
            return 1;
        }

        // Pseudocode: patch the statement under the cursor and its children, the same statement Del
        // would hide. Not vu->item.get_ea(): that is the token's address (BADADDR for a variable, the
        // callee or import for a name), never the statement's instructions.
        auto vu = get_widget_vdui(widget);
        if (vu == nullptr)
            return 0;

        ea_t stmt_ea = BADADDR;
        auto plan = vu->item.citype == VDI_EXPR
            ? strikeout::plan_for_cursor_item(vu->cfunc, vu->item.i, &stmt_ea) : strikeout::patch_plan_t{};
        if (stmt_ea == BADADDR)
        {
            msg("Patch disassembly code: no statement under the cursor\n");
            return 0;
        }

        uint n = apply_plan(plan);
        msg("Patched statement at %a: %u instruction(s)\n", stmt_ea, n);
        vu->refresh_view(true);  // the bytes changed: decompile again

        return 1;
    }

    ea_t do_del_stmt(vdui_t& vu)
    {
        auto cfunc = vu.cfunc;
        auto item = vu.item.i;

        ctreeparent_visitor_ptr_t helper;
        const cinsn_t* stmt = get_stmt_insn(cfunc, item, &helper);
        if (stmt == nullptr)
            return BADADDR;

        ea_t stmt_ea = stmt->ea;

        if (erase_statement(cfunc, stmt, helper.get()))
        {
            cfunc->remove_unused_labels();
#if _DEBUG
            cfunc->verify(ALLOW_UNUSED_LABELS, true);
#endif
        }

        return stmt_ea;
    }

    uint do_flush_patch_stmt(vdui_t& vu)
    {
        auto plan = strikeout::plan_for_stmt_eas(vu.cfunc, {patchstmt_queue.begin(), patchstmt_queue.end()});
        uint n = apply_plan(plan);

        msg("Total: %u\n", n);

        patchstmt_queue.clear();
        return n;
    }

    void do_transfer_to_patch_queue(action_activation_ctx_t* ctx)
    {
        if (!marked.load() || ctx->cur_func == nullptr)
        {
            msg("No hidden statements or not positioned in a function!\n");
            return;
        }

        auto f_ea = ctx->cur_func->start_ea;
        auto& eas = marked.get();

        for (auto it = eas.begin(); it != eas.end(); )
        {
            ea_t ea = *it;
            auto f = get_func(ea);
            if (f != nullptr && f->start_ea == f_ea)
            {
                patchstmt_queue.push_back(ea);
                eas.erase(it++);
            }
            else
            {
                ++it;
            }
        }
        marked.save();
        msg("Removed %u hidden statement(s) and moved to patch queue. Apply it with Alt-Shift-End.\n",
            (uint)patchstmt_queue.size());
    }
};

//--------------------------------------------------------------------------
plugin_t PLUGIN =
{
    IDP_INTERFACE_VERSION,
    PLUGIN_HIDE | PLUGIN_MULTI,
    []()->plugmod_t* { return init_hexrays_plugin() ? new strikeout_plg_t() : nullptr; },
    nullptr,
    nullptr,
    "StrikeOut: Hex-Rays statements editor",
    "",
    "hxstrikeout",
    ""
};
