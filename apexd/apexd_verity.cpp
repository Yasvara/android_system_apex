/*
 * Copyright (C) 2019 The Android Open Source Project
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

#include "apexd_verity.h"

#include <android-base/file.h>
#include <android-base/result.h>
#include <android-base/unique_fd.h>
#include <apexd_rs.h>
#include <verity/hash_tree_builder.h>

#include <array>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "apex_constants.h"
#include "apex_file.h"
#include "apexd_utils.h"

using android::base::ErrnoError;
using android::base::Error;
using android::base::ReadFully;
using android::base::Result;
using android::base::unique_fd;

namespace android {
namespace apex {

namespace {

Result<std::vector<uint8_t>> HexToBin(const std::string& hex) {
  if (hex.empty()) {
    return std::vector<uint8_t>{};
  }
  std::vector<uint8_t> bin(hex.size() / 2);
  int32_t rc = apexd_rs_hex_to_bytes(
      reinterpret_cast<const uint8_t*>(hex.data()), hex.size(), bin.data(),
      bin.size());
  if (rc < 0) {
    return Error(-rc) << "Invalid hex string";
  }
  bin.resize(static_cast<size_t>(rc));
  return bin;
}

}  // namespace

Result<void> VerifyVerityRootDigest(const ApexFile& apex) {
  CHECK(apex.GetImageOffset().has_value());
  CHECK(!apex.IsCompressed());

  auto apex_name = apex.GetManifest().name();
  auto path = apex.GetPath();

  unique_fd fd(
      TEMP_FAILURE_RETRY(open(path.c_str(), O_RDONLY | O_CLOEXEC)));
  if (fd.get() == -1) {
    return ErrnoError() << "Failed to open " << path
                        << " (apex_name: " << apex_name << ")";
  }
  auto verity_data =
      OR_RETURN(apex.VerifyApexVerity(apex.GetBundledPublicKey()));

  auto block_size = verity_data.desc->hash_block_size;
  auto image_size = verity_data.desc->image_size;
  auto salt_bin = OR_RETURN(HexToBin(verity_data.salt));
  auto golden_digest = OR_RETURN(HexToBin(verity_data.root_digest));

  // Fast path: ARMv9.2 hardware SHA-256 + 256 KiB batched pread Merkle verifier
  // in libapexd_rs for standard dm-verity SHA-256 images.
  if (verity_data.hash_algorithm == "sha256" && golden_digest.size() == 32) {
    std::array<uint8_t, 32> actual_root{};
    int32_t rc = apexd_rs_verify_merkle_sha256(
        fd.get(), static_cast<uint64_t>(apex.GetImageOffset().value()),
        static_cast<uint64_t>(image_size), static_cast<uint32_t>(block_size),
        salt_bin.empty() ? nullptr : salt_bin.data(), salt_bin.size(),
        golden_digest.data(), golden_digest.size(), actual_root.data());
    if (rc == 0) {
      return {};
    }
    if (rc == -EIO) {
      std::array<char, 64> hex_buf{};
      int32_t hex_len = apexd_rs_bytes_to_hex(
          actual_root.data(), actual_root.size(),
          reinterpret_cast<uint8_t*>(hex_buf.data()), hex_buf.size(), false);
      std::string calculated_digest_hex =
          hex_len == 64 ? std::string(hex_buf.data(), 64)
                        : BytesToHex(actual_root.data(), actual_root.size());
      auto block_count_total = block_size > 0 ? (image_size / block_size) : 0;
      return Error() << "Root digest mismatch for " << path
                     << " (apex_name: " << apex_name << "). "
                     << "Expected (golden): " << verity_data.root_digest << ", "
                     << "Actual (calculated): " << calculated_digest_hex << ". "
                     << "Hash algorithm: " << verity_data.hash_algorithm << ", "
                     << "Block size: " << block_size << ", "
                     << "Block count: " << block_count_total;
    }
    return Error(-rc) << "Failed to verify SHA-256 Merkle root for " << path
                      << " (apex_name: " << apex_name << ")";
  }

  auto hash_fn = HashTreeBuilder::HashFunction(verity_data.hash_algorithm);
  if (hash_fn == nullptr) {
    return Error() << "Unsupported hash algorithm "
                   << verity_data.hash_algorithm
                   << " for " << path << " (apex_name: " << apex_name << ")";
  }
  auto builder = std::make_unique<HashTreeBuilder>(block_size, hash_fn);
  if (!builder->Initialize(image_size, salt_bin)) {
    return Error() << "Invalid image size " << image_size
                   << " for " << path << " (apex_name: " << apex_name << ")";
  }
  if (lseek(fd, apex.GetImageOffset().value(), SEEK_SET) == -1) {
    return ErrnoError() << "Failed to seek in " << path
                        << " (apex_name: " << apex_name << ")";
  }
  auto block_count = image_size / block_size;
  auto block_count_total = block_count;
  auto buf = std::vector<uint8_t>(block_size);
  while (block_count-- > 0) {
    if (!ReadFully(fd, buf.data(), block_size)) {
      return ErrnoError() << "Failed to read from " << path
                          << " (apex_name: " << apex_name
                          << ", block_index: " << (block_count_total - block_count - 1)
                          << ", block_size: " << block_size << ")";
    }
    if (!builder->Update(buf.data(), block_size)) {
      return Error() << "Failed to build hashtree: Update for " << path
                     << " (apex_name: " << apex_name
                     << ", block_index: " << (block_count_total - block_count - 1) << ")";
    }
  }
  if (!builder->BuildHashTree()) {
    return Error() << "Failed to build hashtree: incomplete data for " << path
                   << " (apex_name: " << apex_name << ")";
  }

  auto digest = builder->root_hash();
  // This returns zero-padded digest.
  // resize() it to compare with golden digest,
  digest.resize(golden_digest.size());
  if (digest != golden_digest) {
    auto calculated_digest_hex = BytesToHex(digest.data(), digest.size());
    return Error() << "Root digest mismatch for " << path
                   << " (apex_name: " << apex_name << "). "
                   << "Expected (golden): " << verity_data.root_digest << ", "
                   << "Actual (calculated): " << calculated_digest_hex << ". "
                   << "Hash algorithm: " << verity_data.hash_algorithm << ", "
                   << "Block size: " << block_size << ", "
                   << "Block count: " << block_count_total;
  }
  return {};
}

}  // namespace apex
}  // namespace android
