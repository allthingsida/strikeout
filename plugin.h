// Copyright (c) 2019-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

/**
 * @file plugin.h
 * @brief StrikeOut plugin header - constants and declarations.
 *
 * Note: Most includes come from pch.h (precompiled header).
 * This file only contains plugin-specific constants.
 */
#pragma once

// ============================================================================
// PCH provides: IDA SDK, libidacpp modules, and namespace aliases
// When PCH is disabled, include everything explicitly
// ============================================================================

#ifndef STRIKEOUT_PCH_INCLUDED
#include <auto.hpp>
#include <hexrays.hpp>
#include <bytes.hpp>
#include <kernwin.hpp>
#include <funcs.hpp>

#include <libidacpp/core/core.hpp>
#include <libidacpp/kernwin/kernwin.hpp>
#include <libidacpp/hexrays/hexrays.hpp>
#include <libidacpp/storage/netnode.hpp>
#include <libidacpp/bytes/bytes.hpp>

using namespace libidacpp::core;
using namespace libidacpp::kernwin;
using namespace libidacpp::hexrays;
#endif

// ============================================================================
// Plugin Constants
// ============================================================================

#define STORE_NODE_NAME                "$ hexrays strikeout-plugin"

#define ACTION_NAME_DELSTMT            "hexrays-strikeout-delstmt"
#define ACTION_NAME_PATCHSTMT          "hexrays-strikeout-patchstmt"
#define ACTION_NAME_PATCHSTMT_FLUSH    "hexrays-strikeout-patchstmt-flush"
#define ACTION_NAME_PATCHSTMT_CLEAR    "hexrays-strikeout-patchstmt-clear"
#define ACTION_NAME_DELSTMTS           "hexrays-strikeout-reset-delstmts"
#define ACTION_NAME_DEL2PATCH          "hexrays-strikeout-del2patch"
#define ACTION_NAME_PATCHCODE          "hexrays-strikeout-patchcode"
#define ACTION_NAME_DISASM_LINEUP      "hexrays-strikeout-disasm-lineup"
#define ACTION_NAME_DISASM_LINEDOWN    "hexrays-strikeout-disasm-linedown"
