/*
 * Copyright (C) 2024 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "apex_sha.h"

#include <android-base/logging.h>
#include <apexd_rs.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <string>

using android::base::Error;
using android::base::Result;

namespace android {
namespace apex {

Result<std::string> CalculateSha512(const std::string& path) {
  LOG(DEBUG) << "Calculating SHA512 of " << path;
  std::array<char, 128> hex{};
  int32_t rc = apexd_rs_sha512_file_hex(
      reinterpret_cast<const uint8_t*>(path.data()), path.size(),
      reinterpret_cast<uint8_t*>(hex.data()), hex.size());
  if (rc != 128) {
    return Error(-rc) << "Failed to calculate SHA512 of " << path;
  }
  return std::string(hex.data(), hex.size());
}

Result<std::string> CalculateSha256(const std::string& path) {
  LOG(DEBUG) << "Calculating SHA256 of " << path;
  std::array<char, 64> hex{};
  int32_t rc = apexd_rs_sha256_file_hex(
      reinterpret_cast<const uint8_t*>(path.data()), path.size(),
      reinterpret_cast<uint8_t*>(hex.data()), hex.size());
  if (rc != 64) {
    return Error(-rc) << "Failed to calculate SHA256 of " << path;
  }
  return std::string(hex.data(), hex.size());
}

}  // namespace apex
}  // namespace android
