/*
 * Stub implementations of the adb mDNS API for builds without mDNS
 * support.  Mirrors what the Debian packaging generates for its adb
 * build (mdns is not compiled in).
 */

#include <cstdint>
#include <optional>
#include <string>

#include "adb_mdns.h"

void init_mdns_transport_discovery(void) {}
void mdns_cleanup(void) {}
std::string mdns_check() {
    return std::string("mdns daemon: not supported in this build");
}
std::string mdns_list_discovered_services() {
    return std::string("mdns daemon: not supported in this build");
}
std::optional<MdnsInfo> mdns_get_connect_service_info(const std::string& name) {
    return std::nullopt;
}
std::optional<MdnsInfo> mdns_get_pairing_service_info(const std::string& name) {
    return std::nullopt;
}
bool adb_secure_connect_by_service_name(const std::string& instance_name) {
    return false;
}
