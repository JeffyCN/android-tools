/*
 * Minimal replacement for the generated pairing.pb.h header.  The
 * original protobuf only defines the PairingPacket.Type enum below, so
 * we provide it inline instead of dragging in libprotobuf.
 */

#pragma once

#include <stdint.h>

namespace adb {
namespace proto {

struct PairingPacket {
    enum Type : uint8_t {
        SPAKE2_MSG = 0,
        PEER_INFO = 1,
    };

    static bool Type_IsValid(int value) { return value == SPAKE2_MSG || value == PEER_INFO; }
};

}  // namespace proto
}  // namespace adb
