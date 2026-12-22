// Copyright (c) 2019-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once

// Marker to indicate PCH is being used
#define STRIKEOUT_PCH_INCLUDED

// IDA SDK and libidacpp PCH (includes STL and IDA SDK core)
#include <libidacpp/pch.hpp>

// libidacpp Module Headers
#include <libidacpp/core/core.hpp>
#include <libidacpp/kernwin/kernwin.hpp>
#include <libidacpp/hexrays/hexrays.hpp>
#include <libidacpp/storage/netnode.hpp>
#include <libidacpp/bytes/bytes.hpp>

// Namespace Aliases (for convenience in source files)
using namespace libidacpp::core;
using namespace libidacpp::kernwin;
using namespace libidacpp::hexrays;
