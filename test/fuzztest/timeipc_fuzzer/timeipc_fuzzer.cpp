/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "timeipc_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <string_ex.h>
#include <fuzzer/FuzzedDataProvider.h>

#include "time_service_fuzz_utils.h"

using namespace OHOS::MiscServices;

namespace OHOS {
namespace {
constexpr int FUZZ_SUCCESS = 0;
constexpr size_t THRESHOLD = 4;
constexpr uint32_t MAX_IPC_CODE = 20;
constexpr uint32_t INVALID_CODE_LOW = 1000;
constexpr uint32_t INVALID_CODE_HIGH = 9999;
constexpr uint32_t UINT32_MAX_MINUS_ONE = UINT32_MAX - 1;
constexpr size_t SMALL_BUFFER_SIZE = 16;
constexpr uint8_t TEST_CASE_COUNT = 14;

enum FuzzTestCase {
    FUZZ_SET_TIME = 0,
    FUZZ_SET_AUTO_TIME,
    FUZZ_SET_TIMEZONE,
    FUZZ_GET_TIMEZONE,
    FUZZ_GET_THREAD_TIME_MS,
    FUZZ_GET_THREAD_TIME_NS,
    FUZZ_CREATE_TIMER,
    FUZZ_START_TIMER,
    FUZZ_STOP_TIMER,
    FUZZ_DESTROY_TIMER,
    FUZZ_PROXY_TIMER,
    FUZZ_RESET_ALL_PROXY,
    FUZZ_RANDOM_CODE,
    FUZZ_INVALID_CODE
};
}

bool FuzzIpcSetTime(FuzzedDataProvider &provider)
{
    std::vector<uint8_t> buffer = provider.ConsumeBytes<uint8_t>(provider.remaining_bytes());
    if (buffer.size() >= THRESHOLD) {
        TimeServiceFuzzUtils::OnRemoteRequestTest(
            static_cast<uint32_t>(ITimeServiceIpcCode::COMMAND_SET_TIME),
            buffer.data(), buffer.size());
    }
    return true;
}

bool FuzzIpcSetAutoTime(FuzzedDataProvider &provider)
{
    std::vector<uint8_t> buffer = provider.ConsumeBytes<uint8_t>(provider.remaining_bytes());
    if (buffer.size() >= THRESHOLD) {
        TimeServiceFuzzUtils::OnRemoteRequestTest(
            static_cast<uint32_t>(ITimeServiceIpcCode::COMMAND_SET_AUTO_TIME),
            buffer.data(), buffer.size());
    }
    return true;
}

bool FuzzIpcSetTimeZone(FuzzedDataProvider &provider)
{
    std::vector<uint8_t> buffer = provider.ConsumeBytes<uint8_t>(provider.remaining_bytes());
    if (buffer.size() >= THRESHOLD) {
        TimeServiceFuzzUtils::OnRemoteRequestTest(
            static_cast<uint32_t>(ITimeServiceIpcCode::COMMAND_SET_TIME_ZONE),
            buffer.data(), buffer.size());
    }
    return true;
}

bool FuzzIpcGetTimeZone(FuzzedDataProvider &provider)
{
    std::vector<uint8_t> buffer = provider.ConsumeBytes<uint8_t>(provider.remaining_bytes());
    if (buffer.size() >= THRESHOLD) {
        TimeServiceFuzzUtils::OnRemoteRequestTest(
            static_cast<uint32_t>(ITimeServiceIpcCode::COMMAND_GET_TIME_ZONE),
            buffer.data(), buffer.size());
    }
    return true;
}

bool FuzzIpcGetThreadTimeMs(FuzzedDataProvider &provider)
{
    std::vector<uint8_t> buffer = provider.ConsumeBytes<uint8_t>(provider.remaining_bytes());
    if (buffer.size() >= THRESHOLD) {
        TimeServiceFuzzUtils::OnRemoteRequestTest(
            static_cast<uint32_t>(ITimeServiceIpcCode::COMMAND_GET_THREAD_TIME_MS),
            buffer.data(), buffer.size());
    }
    return true;
}

bool FuzzIpcGetThreadTimeNs(FuzzedDataProvider &provider)
{
    std::vector<uint8_t> buffer = provider.ConsumeBytes<uint8_t>(provider.remaining_bytes());
    if (buffer.size() >= THRESHOLD) {
        TimeServiceFuzzUtils::OnRemoteRequestTest(
            static_cast<uint32_t>(ITimeServiceIpcCode::COMMAND_GET_THREAD_TIME_NS),
            buffer.data(), buffer.size());
    }
    return true;
}

bool FuzzIpcCreateTimer(FuzzedDataProvider &provider)
{
    std::vector<uint8_t> buffer = provider.ConsumeBytes<uint8_t>(provider.remaining_bytes());
    if (buffer.size() >= THRESHOLD) {
        TimeServiceFuzzUtils::OnRemoteRequestTest(
            static_cast<uint32_t>(ITimeServiceIpcCode::COMMAND_CREATE_TIMER),
            buffer.data(), buffer.size());
    }
    return true;
}

bool FuzzIpcStartTimer(FuzzedDataProvider &provider)
{
    std::vector<uint8_t> buffer = provider.ConsumeBytes<uint8_t>(provider.remaining_bytes());
    if (buffer.size() >= THRESHOLD) {
        TimeServiceFuzzUtils::OnRemoteRequestTest(
            static_cast<uint32_t>(ITimeServiceIpcCode::COMMAND_START_TIMER),
            buffer.data(), buffer.size());
    }
    return true;
}

bool FuzzIpcStopTimer(FuzzedDataProvider &provider)
{
    std::vector<uint8_t> buffer = provider.ConsumeBytes<uint8_t>(provider.remaining_bytes());
    if (buffer.size() >= THRESHOLD) {
        TimeServiceFuzzUtils::OnRemoteRequestTest(
            static_cast<uint32_t>(ITimeServiceIpcCode::COMMAND_STOP_TIMER),
            buffer.data(), buffer.size());
    }
    return true;
}

bool FuzzIpcDestroyTimer(FuzzedDataProvider &provider)
{
    std::vector<uint8_t> buffer = provider.ConsumeBytes<uint8_t>(provider.remaining_bytes());
    if (buffer.size() >= THRESHOLD) {
        TimeServiceFuzzUtils::OnRemoteRequestTest(
            static_cast<uint32_t>(ITimeServiceIpcCode::COMMAND_DESTROY_TIMER),
            buffer.data(), buffer.size());
    }
    return true;
}

bool FuzzIpcProxyTimer(FuzzedDataProvider &provider)
{
    std::vector<uint8_t> buffer = provider.ConsumeBytes<uint8_t>(provider.remaining_bytes());
    if (buffer.size() >= THRESHOLD) {
        TimeServiceFuzzUtils::OnRemoteRequestTest(
            static_cast<uint32_t>(ITimeServiceIpcCode::COMMAND_PROXY_TIMER),
            buffer.data(), buffer.size());
    }
    return true;
}

bool FuzzIpcResetAllProxy(FuzzedDataProvider &provider)
{
    std::vector<uint8_t> buffer = provider.ConsumeBytes<uint8_t>(provider.remaining_bytes());
    if (buffer.size() >= THRESHOLD) {
        TimeServiceFuzzUtils::OnRemoteRequestTest(
            static_cast<uint32_t>(ITimeServiceIpcCode::COMMAND_RESET_ALL_PROXY),
            buffer.data(), buffer.size());
    }
    return true;
}

bool FuzzIpcRandomCode(FuzzedDataProvider &provider)
{
    uint32_t randomCode = provider.ConsumeIntegralInRange<uint32_t>(0, MAX_IPC_CODE);
    std::vector<uint8_t> buffer = provider.ConsumeBytes<uint8_t>(provider.remaining_bytes());
    if (buffer.size() >= THRESHOLD) {
        TimeServiceFuzzUtils::OnRemoteRequestTest(randomCode, buffer.data(), buffer.size());
    }
    return true;
}

bool FuzzIpcInvalidCode(FuzzedDataProvider &provider)
{
    std::vector<uint32_t> invalidCodes = {
        UINT32_MAX,
        UINT32_MAX_MINUS_ONE,
        INVALID_CODE_LOW,
        INVALID_CODE_HIGH
    };

    for (uint32_t code : invalidCodes) {
        std::vector<uint8_t> buffer = provider.ConsumeBytes<uint8_t>(SMALL_BUFFER_SIZE);
        if (buffer.size() >= THRESHOLD) {
            TimeServiceFuzzUtils::OnRemoteRequestTest(code, buffer.data(), buffer.size());
        }
    }
    return true;
}

} // namespace OHOS

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < OHOS::THRESHOLD) {
        return OHOS::FUZZ_SUCCESS;
    }

    FuzzedDataProvider provider(data, size);

    uint8_t testCase = provider.ConsumeIntegral<uint8_t>() % OHOS::TEST_CASE_COUNT;
    switch (testCase) {
        case OHOS::FUZZ_SET_TIME: OHOS::FuzzIpcSetTime(provider); break;
        case OHOS::FUZZ_SET_AUTO_TIME: OHOS::FuzzIpcSetAutoTime(provider); break;
        case OHOS::FUZZ_SET_TIMEZONE: OHOS::FuzzIpcSetTimeZone(provider); break;
        case OHOS::FUZZ_GET_TIMEZONE: OHOS::FuzzIpcGetTimeZone(provider); break;
        case OHOS::FUZZ_GET_THREAD_TIME_MS: OHOS::FuzzIpcGetThreadTimeMs(provider); break;
        case OHOS::FUZZ_GET_THREAD_TIME_NS: OHOS::FuzzIpcGetThreadTimeNs(provider); break;
        case OHOS::FUZZ_CREATE_TIMER: OHOS::FuzzIpcCreateTimer(provider); break;
        case OHOS::FUZZ_START_TIMER: OHOS::FuzzIpcStartTimer(provider); break;
        case OHOS::FUZZ_STOP_TIMER: OHOS::FuzzIpcStopTimer(provider); break;
        case OHOS::FUZZ_DESTROY_TIMER: OHOS::FuzzIpcDestroyTimer(provider); break;
        case OHOS::FUZZ_PROXY_TIMER: OHOS::FuzzIpcProxyTimer(provider); break;
        case OHOS::FUZZ_RESET_ALL_PROXY: OHOS::FuzzIpcResetAllProxy(provider); break;
        case OHOS::FUZZ_RANDOM_CODE: OHOS::FuzzIpcRandomCode(provider); break;
        case OHOS::FUZZ_INVALID_CODE: OHOS::FuzzIpcInvalidCode(provider); break;
        default: break;
    }
    return OHOS::FUZZ_SUCCESS;
}
