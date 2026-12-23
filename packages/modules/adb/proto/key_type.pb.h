/*
 * Minimal replacement for the generated key_type.pb.h header.  The
 * original protobuf only defines the KeyType enum below, so we provide
 * it inline instead of dragging in libprotobuf.
 */

#pragma once

namespace adb {
namespace proto {

enum KeyType : int {
    RSA_2048 = 0,
};

}  // namespace proto
}  // namespace adb
